use serde::{Deserialize, Serialize};

/// Evidence tier of a finding. A tier name is a contract: see each variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tier {
    /// The effect was observed under the execution contract. **Not available in this version**: the
    /// renderer refuses to print it (see [`Tier::renderable`]).
    Confirmed,
    /// A flow claim whose every load-bearing atom was verified by the engine over a complete
    /// region, with hand-written specs, after a model judged it and raised no admissible objection.
    Validated,
    /// A route violates a policy atom the user accepted.
    ValidatedPolicy,
    /// A local misuse pattern on production code, decided by an engine rule. Never "exploitable".
    MisusePresent,
    /// Engine-only flow on strict or wide edges with hand-written atoms; no model judged it.
    /// Users see "candidate, not yet judged". A candidate a model judged and the engine did not
    /// raise stays here, with blocking cause [`BlockingCause::JudgeUnconfirmed`], and users see
    /// "candidate, judged, not raised" ([`Tier::label_with`]).
    Candidate,
    /// The user's own agent host judged a slice; the engine re-derived it. No percentage, ever.
    AgentObserved,
    /// A witness exists but something blocks a stronger tier (see [`BlockingCause`]).
    Plausible,
    /// A review pointer, not a vulnerability claim.
    Assist,
    /// A judge's objection the engine certified: a skeptic cited a check or sanitizer on the
    /// finding's evidence path that the engine's own facts and models show stops the flow
    /// (blocking cause [`BlockingCause::JudgeObjection`]).
    Unresolved,
    /// Killed with an engine-grade certificate. Listed, never deleted.
    Suppressed,
}

impl Tier {
    /// The text users see.
    pub fn label(self) -> &'static str {
        match self {
            Tier::Confirmed => "Confirmed",
            Tier::Validated => "Validated",
            Tier::ValidatedPolicy => "Validated · policy",
            Tier::MisusePresent => "misuse present",
            Tier::Candidate => "candidate, not yet judged",
            Tier::AgentObserved => "agent-observed",
            Tier::Plausible => "Plausible",
            Tier::Assist => "Assist",
            Tier::Unresolved => "Unresolved",
            Tier::Suppressed => "Suppressed with certificate",
        }
    }

    /// What the tier means to a reader who has not seen the word before, in one line: reports print
    /// it under the tier's heading.
    pub fn meaning(self) -> &'static str {
        match self {
            Tier::Confirmed => "Not available in this version.",
            Tier::Validated => {
                "A model judged the path, and its claims agree with the engine's evidence."
            }
            Tier::ValidatedPolicy => "A route breaks a policy you accepted.",
            Tier::MisusePresent => {
                "A risky call or setting. HunterKai does not claim that it can be exploited."
            }
            Tier::Candidate => {
                "A path from outside data to a dangerous call: a place to check, not a proved bug."
            }
            Tier::AgentObserved => {
                "Your agent host judged the path, and the engine checked its claims."
            }
            Tier::Plausible => "Something makes the finding uncertain; each one says what.",
            Tier::Assist => "A pointer for review, not a vulnerability claim.",
            Tier::Unresolved => {
                "A model objected and the engine agreed, or a judgement was not completed."
            }
            Tier::Suppressed => "Ruled out, with an engine certificate.",
        }
    }

    /// The text users see for one finding of this tier whose first blocking cause is `cause`.
    /// A candidate a model judged and the engine did not raise (blocking cause `judge-unconfirmed`)
    /// reads "candidate, judged, not raised", never "not yet judged"; every other finding reads
    /// [`Tier::label`].
    pub fn label_with(self, cause: Option<BlockingCause>) -> &'static str {
        match (self, cause) {
            (Tier::Candidate, Some(BlockingCause::JudgeUnconfirmed)) => {
                "candidate, judged, not raised"
            }
            _ => self.label(),
        }
    }

    /// The word lock: this version can never render "Confirmed".
    pub fn renderable(self) -> bool {
        !matches!(self, Tier::Confirmed)
    }

    /// Tiers shown by default (others are counts behind `--show`).
    pub fn shown_by_default(self) -> bool {
        matches!(
            self,
            Tier::Validated | Tier::ValidatedPolicy | Tier::MisusePresent | Tier::Candidate
        )
    }

    /// Sort rank: stronger evidence first.
    pub fn rank(self) -> u8 {
        match self {
            Tier::Confirmed => 0,
            Tier::Validated => 1,
            Tier::ValidatedPolicy => 2,
            Tier::MisusePresent => 3,
            Tier::Candidate => 4,
            Tier::AgentObserved => 5,
            Tier::Plausible => 6,
            Tier::Assist => 7,
            Tier::Unresolved => 8,
            Tier::Suppressed => 9,
        }
    }
}

/// What kind of claim a finding makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimType {
    /// Attacker-controlled data reaches a dangerous sink.
    Flow,
    /// A local dangerous pattern (weak hash, TLS verification off, hard-coded secret).
    Misuse,
    /// A route violates an accepted policy.
    Policy,
    /// A fact for review (inventory, Assist pointer).
    Fact,
}

/// Strength of the weakest call edge on a witness. Ordered best (`Strict`) to worst (`Unknown`),
/// so the weakest edge of a path is the maximum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EdgeTier {
    /// Exactly one target proved, or a hand-written model.
    Strict,
    /// A small set of possible targets (fan-out within the limit), or a name-based method match.
    Wide,
    /// A large fan-out.
    Weak,
    /// The callee could not be resolved; taint was carried through by the default rule.
    Unknown,
}

/// The first reason a witness could not reach a stronger tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BlockingCause {
    /// The source was matched by a naming heuristic, not a typed hand-written atom.
    HeuristicSource,
    /// The sink was matched by a naming heuristic (for example any `.execute` method).
    HeuristicSink,
    /// The sink applies only under a condition HunterKai could not decide at this call (an
    /// options object it cannot see, a flag of unknown value).
    UndecidedCondition,
    /// The path relies on a spec atom the user wrote but has not accepted.
    UnacceptedAtom,
    /// The path passes through a call HunterKai could not resolve.
    UnknownCallee,
    /// The path uses a high fan-out call edge.
    WeakEdge,
    /// Part of the chop lies in a partial, skipped, crashed or capped region.
    IncompleteRegion,
    /// The class is held below Validated: its precision is not measured yet.
    HeldClass,
    /// A work bound was hit while searching this path.
    Capped,
    /// The BYOK budget ran out before this candidate was judged.
    Budget,
    /// The candidate was eligible but no model judged it (provider error, refusal, timeout,
    /// cancellation, or an answer that could not be used). A judge's decline is a judgement:
    /// [`BlockingCause::JudgeUnconfirmed`].
    NotJudged,
    /// The path passes through state kept across calls: a value stored at run time into a
    /// module-level name or a module-level object and read back elsewhere, possibly in another
    /// request.
    SharedState,
    /// A route breaks an accepted policy. The route checks are found from spec data and from
    /// the code's shape, without control flow, so its findings are held at Plausible.
    PolicyPilot,
    /// The path passes through a database: a request wrote the value through an ORM or
    /// database client and a later read brought it back. That store is modelled from spec data
    /// (writes and reads paired by their model), not proved: nothing shows the read returns
    /// what the write stored.
    ModelledStore,
    /// Reserved: the path rests on an atom drafted from a library's documentation that no person
    /// has reviewed ([`AtomOrigin::Drafted`]). Nothing produces it yet.
    UnreviewedAtom,
    /// Reserved: the path rests on an atom that was proposed but not accepted
    /// ([`AtomOrigin::Proposed`]). Nothing produces it yet.
    ProposedAtom,
    /// Reserved: the path lies in a file of a language analysed only as a preview
    /// ([`crate::LanguageBand::Preview`]). Nothing produces it yet.
    PreviewLanguage,
    /// A model judged the candidate and the engine did not raise it: the model declined, its
    /// load-bearing claim atoms were incomplete or did not all verify, or the chop holds a check
    /// the engine cannot rule out as a guard and no verified `unguarded` atom. The finding stays a
    /// candidate and is listed as one.
    JudgeUnconfirmed,
    /// A skeptic objected that a check or sanitizer on the evidence path stops the flow, and the
    /// engine certified the objection from its own recorded facts and models. The finding is
    /// Unresolved. An objection the engine could not certify is a dispute and sets no cause.
    JudgeObjection,
    /// A misuse pattern that the code reaches only when a setting of the application selects it
    /// (an environment variable, a configuration field, a parameter), so it is off when the
    /// setting is left alone. The finding's message names the setting.
    ConfiguredSetting,
    /// A misuse pattern whose surroundings point to a harmless use that HunterKai could not
    /// confirm. The finding's message says what is assumed.
    AssumedSafeUse,
    /// The finding's rule is held for review (`held_for_review` in the rule's own data): on
    /// ordinary code it still raises more false alarms than real findings. A flow rule can be held
    /// for its findings that pass through several functions alone
    /// ([`BlockingCause::HELD_THROUGH_FUNCTIONS`]). Only a finding that nothing else blocks has this
    /// cause.
    HeldRule,
}

impl BlockingCause {
    /// What a finding with the cause [`BlockingCause::HeldRule`] says in place of the cause's label
    /// when its rule is held for the findings that pass through several functions alone.
    pub const HELD_THROUGH_FUNCTIONS: &'static str = "this rule is held for findings that pass \
         through several functions: more of them are false alarms than real on ordinary code";

    /// Every cause, in declaration order.
    pub const ALL: [BlockingCause; 22] = [
        BlockingCause::HeuristicSource,
        BlockingCause::HeuristicSink,
        BlockingCause::UndecidedCondition,
        BlockingCause::UnacceptedAtom,
        BlockingCause::UnknownCallee,
        BlockingCause::WeakEdge,
        BlockingCause::IncompleteRegion,
        BlockingCause::HeldClass,
        BlockingCause::Capped,
        BlockingCause::Budget,
        BlockingCause::NotJudged,
        BlockingCause::SharedState,
        BlockingCause::PolicyPilot,
        BlockingCause::ModelledStore,
        BlockingCause::UnreviewedAtom,
        BlockingCause::ProposedAtom,
        BlockingCause::PreviewLanguage,
        BlockingCause::JudgeUnconfirmed,
        BlockingCause::JudgeObjection,
        BlockingCause::ConfiguredSetting,
        BlockingCause::AssumedSafeUse,
        BlockingCause::HeldRule,
    ];

    /// What the cause means, as one line of plain text users see after the tier.
    pub fn label(self) -> &'static str {
        match self {
            BlockingCause::HeuristicSource => "where the data comes from was guessed from a name",
            BlockingCause::HeuristicSink => "the dangerous call was guessed from its name",
            BlockingCause::UndecidedCondition => {
                "it applies only under a condition HunterKai could not decide"
            }
            BlockingCause::UnacceptedAtom => "relies on a library rule you have not accepted",
            BlockingCause::UnknownCallee => "passes through a call HunterKai could not resolve",
            BlockingCause::WeakEdge => "passes through a call that could reach many functions",
            BlockingCause::IncompleteRegion => "part of the path was not fully analysed",
            BlockingCause::HeldClass => "precision for this class is not measured yet",
            BlockingCause::Capped => "a work limit was reached",
            BlockingCause::Budget => "budget ran out before it was judged",
            BlockingCause::NotJudged => {
                "no model judged it: the call failed or was cancelled, or no usable answer came back"
            }
            BlockingCause::SharedState => {
                "passes through state kept across requests (a module-level name or object)"
            }
            BlockingCause::PolicyPilot => {
                "a policy violation; route checks are read from the code's shape and can be wrong"
            }
            BlockingCause::ModelledStore => {
                "passes through a database write and a later read: the store is modelled, not proved"
            }
            BlockingCause::UnreviewedAtom => {
                "relies on a drafted library rule that no person has reviewed"
            }
            BlockingCause::ProposedAtom => "relies on a proposed library rule that is not accepted",
            BlockingCause::PreviewLanguage => "the language is analysed as a preview only",
            BlockingCause::JudgeUnconfirmed => {
                "a model judged it and it was not raised: a decline, a load-bearing claim that did \
                 not verify, or a check on the path that may be a guard"
            }
            BlockingCause::JudgeObjection => {
                "a model objected, and the engine certified from its own facts and models that a \
                 check or sanitizer on the evidence path stops the flow"
            }
            BlockingCause::ConfiguredSetting => {
                "applies only when a setting of the application switches it on"
            }
            BlockingCause::AssumedSafeUse => {
                "the code suggests a harmless use that HunterKai could not confirm"
            }
            BlockingCause::HeldRule => {
                "this rule still raises more false alarms than real findings on ordinary code"
            }
        }
    }
}

/// Whether the path condition was checked by a solver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathCondition {
    Checked,
    #[default]
    Unchecked,
    Unknown,
}

/// Outcome of an execution attempt. HunterKai never executes, so every record is `NotAttempted`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    #[default]
    NotAttempted,
    EnvFailed,
    RanNotTriggered,
    RanPartial,
    Executed,
    HarnessError,
    ValidatorUndecided,
}

/// Disposition of a finding, with where it came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    #[default]
    Open,
    RefutedWithEngineCertificate,
    HumanDismissed,
    Baselined,
}

/// Who wrote a spec atom.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AtomOrigin {
    /// A hand-written atom shipped in HunterKai's spec packs.
    Builtin,
    /// An atom the user wrote and accepted at a terminal.
    User,
    /// A naming heuristic shipped in HunterKai's packs; never enough for Validated.
    Heuristic,
    /// Reserved: an atom drafted from a library's documentation (by a model or a tool) that no
    /// person has reviewed. Nothing produces it yet. A finding resting on it is capped at
    /// Plausible, with the blocking cause `unreviewed-atom`.
    Drafted,
    /// Reserved: an atom put forward for acceptance and not accepted. Nothing produces it yet. A
    /// finding resting on it is capped at Plausible, with the blocking cause `proposed-atom`.
    Proposed,
    /// Reserved: an atom learned from observed behaviour. Nothing produces it yet, and the rule
    /// that would let a finding rest on it is not written, so it is treated like a drafted atom:
    /// a finding resting on it is capped at Plausible, with the blocking cause
    /// `unreviewed-atom`.
    Witnessed,
}

impl AtomOrigin {
    /// Every origin, in declaration order.
    pub const ALL: [AtomOrigin; 6] = [
        AtomOrigin::Builtin,
        AtomOrigin::User,
        AtomOrigin::Heuristic,
        AtomOrigin::Drafted,
        AtomOrigin::Proposed,
        AtomOrigin::Witnessed,
    ];

    /// True for the origins that are reserved: readers accept them and nothing writes them yet.
    pub fn is_reserved(self) -> bool {
        matches!(
            self,
            AtomOrigin::Drafted | AtomOrigin::Proposed | AtomOrigin::Witnessed
        )
    }

    /// The blocking cause a reserved origin puts on every finding that rests on such an atom
    /// (the finding is capped at Plausible). `None` for the origins whose causes the flow
    /// analysis and the tiering rules already decide: `builtin`, `user` and `heuristic`.
    pub fn reserved_cause(self) -> Option<BlockingCause> {
        match self {
            AtomOrigin::Builtin | AtomOrigin::User | AtomOrigin::Heuristic => None,
            AtomOrigin::Drafted | AtomOrigin::Witnessed => Some(BlockingCause::UnreviewedAtom),
            AtomOrigin::Proposed => Some(BlockingCause::ProposedAtom),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmed_is_locked() {
        assert!(!Tier::Confirmed.renderable());
        assert!(Tier::Candidate.renderable());
        assert_eq!(Tier::Candidate.label(), "candidate, not yet judged");
    }

    #[test]
    fn every_tier_has_a_one_line_meaning_without_the_locked_word() {
        for tier in [
            Tier::Confirmed,
            Tier::Validated,
            Tier::ValidatedPolicy,
            Tier::MisusePresent,
            Tier::Candidate,
            Tier::AgentObserved,
            Tier::Plausible,
            Tier::Assist,
            Tier::Unresolved,
            Tier::Suppressed,
        ] {
            let meaning = tier.meaning();
            assert!(meaning.ends_with('.') && meaning.len() < 100, "{meaning}");
            assert!(!meaning.to_lowercase().contains("confirm"), "{meaning}");
        }
    }

    #[test]
    fn no_blocking_cause_label_uses_an_internal_word() {
        for cause in BlockingCause::ALL {
            let label = cause.label();
            for word in [
                "atom",
                "chop",
                "edge",
                "heuristic",
                "sink",
                "labelled sample",
            ] {
                assert!(!label.contains(word), "{cause:?}: {label}");
            }
        }
    }

    #[test]
    fn origins_serialize_in_kebab_case_and_round_trip() {
        for (origin, name) in [
            (AtomOrigin::Builtin, "builtin"),
            (AtomOrigin::User, "user"),
            (AtomOrigin::Heuristic, "heuristic"),
            (AtomOrigin::Drafted, "drafted"),
            (AtomOrigin::Proposed, "proposed"),
            (AtomOrigin::Witnessed, "witnessed"),
        ] {
            assert_eq!(
                serde_json::to_value(origin).unwrap(),
                serde_json::json!(name)
            );
            let back: AtomOrigin = serde_json::from_value(serde_json::json!(name)).unwrap();
            assert_eq!(back, origin);
        }
        assert_eq!(AtomOrigin::ALL.len(), 6);
        assert!(serde_json::from_value::<AtomOrigin>(serde_json::json!("invented")).is_err());
    }

    #[test]
    fn reserved_origins_block_a_stronger_tier() {
        assert!(!AtomOrigin::Builtin.is_reserved());
        assert_eq!(AtomOrigin::Builtin.reserved_cause(), None);
        assert_eq!(AtomOrigin::User.reserved_cause(), None);
        assert_eq!(AtomOrigin::Heuristic.reserved_cause(), None);
        for origin in [
            AtomOrigin::Drafted,
            AtomOrigin::Proposed,
            AtomOrigin::Witnessed,
        ] {
            assert!(origin.is_reserved(), "{origin:?}");
            assert!(origin.reserved_cause().is_some(), "{origin:?}");
        }
        assert_eq!(
            AtomOrigin::Drafted.reserved_cause(),
            Some(BlockingCause::UnreviewedAtom)
        );
        assert_eq!(
            AtomOrigin::Proposed.reserved_cause(),
            Some(BlockingCause::ProposedAtom)
        );
    }

    #[test]
    fn the_reserved_blocking_causes_have_fixed_names() {
        for (cause, name) in [
            (BlockingCause::UnreviewedAtom, "unreviewed-atom"),
            (BlockingCause::ProposedAtom, "proposed-atom"),
            (BlockingCause::PreviewLanguage, "preview-language"),
        ] {
            assert_eq!(
                serde_json::to_value(cause).unwrap(),
                serde_json::json!(name)
            );
            let back: BlockingCause = serde_json::from_value(serde_json::json!(name)).unwrap();
            assert_eq!(back, cause);
            assert!(!cause.label().is_empty());
        }
    }

    #[test]
    fn the_judge_blocking_causes_have_fixed_names() {
        for (cause, name) in [
            (BlockingCause::JudgeUnconfirmed, "judge-unconfirmed"),
            (BlockingCause::JudgeObjection, "judge-objection"),
        ] {
            assert_eq!(
                serde_json::to_value(cause).unwrap(),
                serde_json::json!(name)
            );
            let back: BlockingCause = serde_json::from_value(serde_json::json!(name)).unwrap();
            assert_eq!(back, cause);
            assert!(!cause.label().is_empty());
        }
        // Only a certified objection sets the cause, and its label never claims the code is safe.
        let label = BlockingCause::JudgeObjection.label();
        assert!(label.contains("certified"), "{label}");
        assert!(!label.contains("safe"), "{label}");
    }

    #[test]
    fn the_misuse_context_causes_have_fixed_names() {
        for (cause, name) in [
            (BlockingCause::ConfiguredSetting, "configured-setting"),
            (BlockingCause::AssumedSafeUse, "assumed-safe-use"),
        ] {
            assert_eq!(
                serde_json::to_value(cause).unwrap(),
                serde_json::json!(name)
            );
            let back: BlockingCause = serde_json::from_value(serde_json::json!(name)).unwrap();
            assert_eq!(back, cause);
            // Neither label claims that the code is safe.
            assert!(!cause.label().contains("safe"), "{}", cause.label());
        }
    }

    #[test]
    fn a_held_rule_has_a_fixed_name_and_says_what_is_wrong_with_the_rule() {
        let cause = BlockingCause::HeldRule;
        assert_eq!(
            serde_json::to_value(cause).unwrap(),
            serde_json::json!("held-rule")
        );
        let back: BlockingCause = serde_json::from_value(serde_json::json!("held-rule")).unwrap();
        assert_eq!(back, cause);
        // The line is about the rule: it never says that the finding is false or the code safe.
        for says in [cause.label(), BlockingCause::HELD_THROUGH_FUNCTIONS] {
            assert!(says.starts_with("this rule"), "{says}");
            assert!(!says.contains("safe"), "{says}");
        }
    }

    /// The position of a cause in [`BlockingCause::ALL`]. The match has no wildcard, so a new
    /// cause does not compile until it is placed here, and the test below then needs it in `ALL`.
    fn position(cause: BlockingCause) -> usize {
        match cause {
            BlockingCause::HeuristicSource => 0,
            BlockingCause::HeuristicSink => 1,
            BlockingCause::UndecidedCondition => 2,
            BlockingCause::UnacceptedAtom => 3,
            BlockingCause::UnknownCallee => 4,
            BlockingCause::WeakEdge => 5,
            BlockingCause::IncompleteRegion => 6,
            BlockingCause::HeldClass => 7,
            BlockingCause::Capped => 8,
            BlockingCause::Budget => 9,
            BlockingCause::NotJudged => 10,
            BlockingCause::SharedState => 11,
            BlockingCause::PolicyPilot => 12,
            BlockingCause::ModelledStore => 13,
            BlockingCause::UnreviewedAtom => 14,
            BlockingCause::ProposedAtom => 15,
            BlockingCause::PreviewLanguage => 16,
            BlockingCause::JudgeUnconfirmed => 17,
            BlockingCause::JudgeObjection => 18,
            BlockingCause::ConfiguredSetting => 19,
            BlockingCause::AssumedSafeUse => 20,
            BlockingCause::HeldRule => 21,
        }
    }

    #[test]
    fn every_blocking_cause_is_listed_once_in_declaration_order() {
        for (i, cause) in BlockingCause::ALL.iter().enumerate() {
            assert_eq!(position(*cause), i, "{cause:?}");
        }
        let mut sorted = BlockingCause::ALL.to_vec();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), BlockingCause::ALL.len());
    }

    #[test]
    fn every_blocking_cause_label_is_one_clean_line() {
        for cause in BlockingCause::ALL {
            let label = cause.label();
            assert!(!label.is_empty(), "{cause:?}");
            assert_eq!(label.trim(), label, "{cause:?}: {label:?}");
            assert!(
                !label.contains("  "),
                "{cause:?} holds a run of spaces: {label:?}"
            );
            assert!(
                !label.chars().any(char::is_control),
                "{cause:?} holds a control character: {label:?}"
            );
        }
    }

    #[test]
    fn a_candidate_a_model_judged_never_reads_not_yet_judged() {
        assert_eq!(
            Tier::Candidate.label_with(Some(BlockingCause::JudgeUnconfirmed)),
            "candidate, judged, not raised"
        );
        // Not judged (no cause, a budget or a provider failure) keeps the tier's label.
        for cause in [
            None,
            Some(BlockingCause::Budget),
            Some(BlockingCause::NotJudged),
        ] {
            assert_eq!(Tier::Candidate.label_with(cause), Tier::Candidate.label());
        }
        // Every other tier keeps its label whatever the cause.
        for tier in [
            Tier::Validated,
            Tier::MisusePresent,
            Tier::Plausible,
            Tier::Unresolved,
        ] {
            for cause in BlockingCause::ALL {
                assert_eq!(
                    tier.label_with(Some(cause)),
                    tier.label(),
                    "{tier:?} {cause:?}"
                );
            }
        }
    }

    #[test]
    fn a_decline_is_a_judgement_and_not_judged_says_no_model_judged_it() {
        // A hunter's decline records `judge-unconfirmed`: judged, not raised.
        let label = BlockingCause::JudgeUnconfirmed.label();
        assert!(label.starts_with("a model judged it"), "{label}");
        assert!(label.contains("decline"), "{label}");
        let label = BlockingCause::NotJudged.label();
        assert!(label.starts_with("no model judged it"), "{label}");
        assert!(!label.contains("decline"), "{label}");
    }

    #[test]
    fn weakest_edge_is_max() {
        let path = [EdgeTier::Strict, EdgeTier::Weak, EdgeTier::Wide];
        assert_eq!(path.iter().max(), Some(&EdgeTier::Weak));
    }
}
