//! Re-checking a judge's claim atoms (`submit_claims`) and the tier that follows.
//!
//! A judge never writes a verdict: it submits typed claim atoms ([`ClaimAtom`]) that cite the
//! nodes and the witness of one finding's slice. The engine checks each atom against what it
//! recorded for the finding, and alone decides the tier:
//!
//! | Atom | Verified when |
//! |---|---|
//! | `flows` | it cites this scan, the witness's source and sink nodes, the witness id and the finding's class |
//! | `source_controlled` | it cites the source node and a hand-written built-in source atom of the finding: an API source (role `source`), or a callback, decorator or class-method rule that made the handler parameter a source (role `param-source`) |
//! | `reaches_position` | it cites the sink node and the position the engine derived (or the sink atom requires) |
//! | `no_class_sanitizer` | it cites the witness and class, the chop is fully analysed and holds no sanitizer for that class (one for another class, or the sink itself, is none) |
//! | `unguarded` | it cites the witness, the chop is fully analysed and holds no check that could be a guard |
//! | `path_feasible`, `policy_violation` | never in this version (no solver, no accepted policy); recorded |
//! | `neutralizer_at` | from a skeptic, citing a node of the slice, when the engine certifies the objection (see below); any other objection at a node of the slice is a dispute |
//! | `decline`, `judgement_note` | never: judgement only, recorded |
//!
//! An atom citing another scan, a node id that does not exist in this scan, or a node of another
//! finding's slice is not verified, with the reason.
//!
//! The record lists a rule that made a handler parameter a source twice: under its own role
//! (`callback`, `decorator` or `rule`, as for every rule that typed a parameter) and as
//! `param-source`. Only the second makes it a source of the finding: a rule that merely typed a
//! parameter, a type rule, a sink or a propagator is never accepted as `spec_atom`, and neither
//! is a naming heuristic, whose `param-source` entry has the origin `heuristic`.
//!
//! # Outcomes
//!
//! Only a finding the scan made a **Candidate** can change tier; every other tier is kept. The
//! rules are the same for a BYOK judge and an agent host:
//!
//! * not judged (`not_judged`): it stays a Candidate, with blocking cause `budget` or
//!   `not-judged`;
//! * a hunter whose submission holds verified `flows`, `source_controlled`, `reaches_position` and
//!   `no_class_sanitizer` atoms and no other atom that failed to verify (judgement-only atoms and
//!   path conditions aside), and, when the finding's chop holds any check, a verified `unguarded`
//!   atom: **Validated** for a BYOK judge, **agent-observed** for an agent host; judgement-only
//!   atoms alone never give either. `unguarded` verifies only on a chop without checks, so a
//!   finding whose chop holds a check the engine cannot rule out as a guard is never raised, and
//!   the engine says so, naming the first check's place ([`ClaimContext::guarded_chop`]);
//! * any other hunter submission (a decline, a load-bearing atom missing, an atom that did not
//!   verify, or a chop that holds checks): it stays a Candidate, with blocking cause
//!   `judge-unconfirmed` ("candidate, judged, not raised"), and is listed as one;
//! * a skeptic's objection ([`ClaimContext::objection_state`]): only the first `neutralizer_at`
//!   that cites a node of the finding's slice counts.
//!   - **Certified**, when the engine's own facts show the objection holds: a `guard` objection
//!     citing a guard node whose check carries a recorded control fact (its result decides
//!     whether the sink runs) and that the engine's check models accept as excluding the
//!     finding's class; a `sanitizer` objection citing a call whose result carries the value to
//!     the sink and that the engine's models accept as a sanitizer for the class. The finding is
//!     **Unresolved**, with blocking cause `judge-objection`, whatever the hunter said.
//!   - **Disputed**, otherwise: the tier is the hunter's outcome, unchanged, and the reports say
//!     a model disputed the finding at the cited place and why the engine could not certify it.
//!     `source-not-controlled` and `sink-not-dangerous` objections are always disputes: no
//!     engine fact can certify them.
//!   - **Refused**, when no objection cites a node of the slice (another scan, a node of no
//!     slice or of another finding's slice): not verified, with the reason, recorded, and it
//!     changes nothing.
//!
//! A judge that cannot confirm a candidate therefore never hides it, and neither does a model's
//! objection: only an objection the engine certifies moves a candidate out of the default list.
//! In this version no analysis records the facts certification needs (a check or sanitizer the
//! models accept for a flow's class already cuts the flow), so every objection is a dispute.
//!
//! "Confirmed" is never produced.
//!
//! # Reading atoms
//!
//! Atoms come from models and agent hosts, so [`parse_atoms`] reads them strictly before any
//! check: a list of at most a fixed number of objects, each tagged by `atom` with one of the
//! kinds above, holding exactly that kind's fields (no unknown field, none missing), node
//! references as `{scan_id, node}` with a well-formed scan id, known class, position and decline
//! names, and every string bounded. Anything else is refused with an error that names the atom
//! and the field; nothing of a refused submission is recorded.

use std::collections::BTreeSet;

use hunterkai_core::atoms::{ClaimAtom, DeclineReason, NodeRef, SinkPosition};
use hunterkai_core::record::{AtomRole, Finding, Location};
use hunterkai_core::{AtomOrigin, BlockingCause, Tier, VulnClass};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use hunterkai_report::Objection;

use crate::evidence::{
    AtomCheck, FlowEvidence, JUDGEMENTS_VERSION, Judge, JudgeKind, JudgeRole, Judgements, NodeRole,
    NotJudged, RunEvidence, Submission, display_order,
};
use crate::runs::valid_scan_id;

/// Longest witness id an atom may cite.
const MAX_WITNESS_CHARS: usize = 128;
/// Longest spec atom id, policy atom id or neutralizer mechanism.
const MAX_NAME_CHARS: usize = 256;
/// Longest path condition.
const MAX_CONDITION_CHARS: usize = 2000;
/// Longest judgement note code or guard kind.
const MAX_CODE_CHARS: usize = 64;
/// Most guard kinds in one `unguarded` atom.
const MAX_GUARD_KINDS: usize = 16;

/// Every atom kind and its fields besides `atom`.
const ATOM_FIELDS: [(&str, &[&str]); 10] = [
    ("flows", &["source", "sink", "class", "witness"]),
    ("source_controlled", &["source", "spec_atom"]),
    ("reaches_position", &["sink", "position"]),
    ("no_class_sanitizer", &["witness", "class"]),
    ("unguarded", &["witness", "guard_kinds"]),
    ("path_feasible", &["witness", "condition"]),
    ("policy_violation", &["route", "policy_atom"]),
    ("neutralizer_at", &["node", "mechanism"]),
    ("decline", &["reason"]),
    ("judgement_note", &["code"]),
];

/// At most 64 characters of untrusted text, for an error message (`{:?}` escapes it).
fn shown(s: &str) -> String {
    s.chars().take(64).collect()
}

/// A string of `min..=max` characters.
fn bounded(field: &str, v: &Value, min: usize, max: usize) -> Result<(), String> {
    let Value::String(s) = v else {
        return Err(format!("{field} must be a string"));
    };
    let n = s.chars().count();
    if n < min {
        return Err(format!("{field} must not be empty"));
    }
    if n > max {
        return Err(format!("{field} is longer than {max} characters"));
    }
    Ok(())
}

/// A string naming one value of a closed list (a class, position or decline reason).
fn named<T: DeserializeOwned>(field: &str, v: &Value, what: &str) -> Result<(), String> {
    let Value::String(s) = v else {
        return Err(format!("{field} must be a string"));
    };
    serde_json::from_value::<T>(v.clone())
        .map(|_| ())
        .map_err(|_| format!("{field}: {:?} is not {what}", shown(s)))
}

/// A node reference: exactly `scan_id` (a well-formed scan id) and `node` (0 to 2^32 - 1).
fn node_ref(field: &str, v: &Value) -> Result<(), String> {
    let Value::Object(m) = v else {
        return Err(format!(
            "{field} must be a node reference {{\"scan_id\", \"node\"}}"
        ));
    };
    if let Some(k) = m.keys().find(|k| *k != "scan_id" && *k != "node") {
        return Err(format!("{field}: unknown field {:?}", shown(k)));
    }
    match m.get("scan_id") {
        Some(Value::String(s)) if valid_scan_id(s) => {}
        Some(Value::String(_)) => return Err(format!("{field}.scan_id is not a valid scan id")),
        _ => return Err(format!("{field}.scan_id must be a scan id string")),
    }
    match m.get("node").and_then(Value::as_u64) {
        Some(n) if n <= u64::from(u32::MAX) => Ok(()),
        _ => Err(format!(
            "{field}.node must be an integer from 0 to {}",
            u32::MAX
        )),
    }
}

/// Check one field of an atom.
fn field(name: &str, v: &Value) -> Result<(), String> {
    match name {
        "source" | "sink" | "route" | "node" => node_ref(name, v),
        "witness" => bounded(name, v, 1, MAX_WITNESS_CHARS),
        "class" => named::<VulnClass>(name, v, "a vulnerability class"),
        "position" => named::<SinkPosition>(name, v, "a sink position"),
        "reason" => named::<DeclineReason>(name, v, "a decline reason"),
        "spec_atom" | "policy_atom" | "mechanism" => bounded(name, v, 1, MAX_NAME_CHARS),
        "condition" => bounded(name, v, 0, MAX_CONDITION_CHARS),
        "code" => bounded(name, v, 1, MAX_CODE_CHARS),
        "guard_kinds" => {
            let Value::Array(kinds) = v else {
                return Err("guard_kinds must be a list of strings".into());
            };
            if kinds.len() > MAX_GUARD_KINDS {
                return Err(format!(
                    "guard_kinds holds more than {MAX_GUARD_KINDS} kinds"
                ));
            }
            kinds
                .iter()
                .try_for_each(|k| bounded("guard_kinds[]", k, 1, MAX_CODE_CHARS))
        }
        other => Err(format!("unknown field {:?}", shown(other))),
    }
}

/// Read one claim atom strictly.
fn parse_atom(v: &Value) -> Result<ClaimAtom, String> {
    let Value::Object(m) = v else {
        return Err("a claim atom must be an object".into());
    };
    let tag = match m.get("atom") {
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err("\"atom\" must be a string".into()),
        None => return Err("a claim atom needs an \"atom\" field naming its kind".into()),
    };
    let Some((tag, fields)) = ATOM_FIELDS.iter().find(|(t, _)| *t == tag).copied() else {
        let kinds: Vec<&str> = ATOM_FIELDS.iter().map(|(t, _)| *t).collect();
        return Err(format!(
            "{:?} is not a claim atom kind; the kinds are {}",
            shown(tag),
            kinds.join(", ")
        ));
    };
    if let Some(k) = m
        .keys()
        .find(|k| k.as_str() != "atom" && !fields.contains(&k.as_str()))
    {
        return Err(format!("unknown field {:?} for a {tag} atom", shown(k)));
    }
    for name in fields {
        match m.get(*name) {
            None | Some(Value::Null) => return Err(format!("a {tag} atom needs {name:?}")),
            Some(v) => field(name, v)?,
        }
    }
    let object: Map<String, Value> = m.clone();
    serde_json::from_value(Value::Object(object)).map_err(|_| format!("not a valid {tag} atom"))
}

/// Read a judge's claim atoms strictly: a list of 1 to `max` atoms. The error names the first
/// atom and field that are not valid.
pub fn parse_atoms(v: &Value, max: usize) -> Result<Vec<ClaimAtom>, String> {
    let Value::Array(items) = v else {
        return Err("atoms must be a list of claim atoms".into());
    };
    if items.is_empty() {
        return Err("atoms is empty".into());
    }
    if items.len() > max {
        return Err(format!("at most {max} atoms in one submission"));
    }
    items
        .iter()
        .enumerate()
        .map(|(i, a)| parse_atom(a).map_err(|e| format!("atoms[{i}]: {e}")))
        .collect()
}

/// How a skeptic says a flow is neutralised: the `mechanism` of a `neutralizer_at` atom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectionMechanism {
    /// A call escapes, encodes, validates or converts the data so it is safe for the class.
    Sanitizer,
    /// A check stops the flow when it fails.
    Guard,
    /// The source does not give an attacker control of the data.
    SourceNotControlled,
    /// The sink does not use the data in a dangerous way at this position.
    SinkNotDangerous,
}

impl ObjectionMechanism {
    /// Every mechanism, in the order the prompts and docs name them.
    pub const ALL: [ObjectionMechanism; 4] = [
        ObjectionMechanism::Sanitizer,
        ObjectionMechanism::Guard,
        ObjectionMechanism::SourceNotControlled,
        ObjectionMechanism::SinkNotDangerous,
    ];

    /// The name a `neutralizer_at` atom writes.
    pub fn name(self) -> &'static str {
        match self {
            ObjectionMechanism::Sanitizer => "sanitizer",
            ObjectionMechanism::Guard => "guard",
            ObjectionMechanism::SourceNotControlled => "source-not-controlled",
            ObjectionMechanism::SinkNotDangerous => "sink-not-dangerous",
        }
    }

    /// The mechanism a `neutralizer_at` atom names, if it names one of [`Self::ALL`] exactly.
    pub fn parse(name: &str) -> Option<ObjectionMechanism> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }
}

/// A skeptic's objection at a node of the finding's slice, with what the engine made of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dispute {
    /// The node the skeptic cited.
    pub node: u32,
    /// The node's role on the slice.
    pub role: NodeRole,
    /// The mechanism as the skeptic named it (model text, at most 256 characters).
    pub mechanism: String,
    /// Engine text: what the engine certified, or why it could not certify the objection.
    pub reason: String,
    /// Where the cited node is: a witness step's place, or the first located site of a guard's
    /// check. `None` for a sanitizer, or a guard the flow analysis did not locate.
    pub site: Option<Location>,
    /// The guard or sanitizer the node stands for (engine text quoting repository names).
    pub what: Option<String>,
}

/// What a skeptic's atoms amount to for one finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectionState {
    /// No `neutralizer_at` atom.
    None,
    /// Every `neutralizer_at` cites a node outside the finding's slice: recorded, no effect.
    Refused,
    /// The first objection at a node of the slice, which the engine could not certify: the
    /// finding keeps the hunter's outcome and stays listed.
    Disputed(Dispute),
    /// The first objection at a node of the slice, certified by the engine's own facts and
    /// models: the finding is Unresolved.
    Certified(Dispute),
}

/// The role of a node as the reasons name it.
fn role_phrase(role: NodeRole) -> &'static str {
    match role {
        NodeRole::Source => "the source",
        NodeRole::Step => "a step of the witness",
        NodeRole::Sink => "the sink",
        NodeRole::Guard => "a check on the chop",
        NodeRole::Sanitizer => "a sanitizer on the chop",
    }
}

/// `path:line` of a place (repository data: escape before display).
fn place_text(loc: &Location) -> String {
    if loc.span.start_line > 0 {
        format!("{}:{}", loc.path, loc.span.start_line)
    } else {
        loc.path.clone()
    }
}

/// What checking one finding's atoms needs.
pub struct ClaimContext<'a> {
    pub scan_id: &'a str,
    /// The finding as the scan recorded it.
    pub finding: &'a Finding,
    pub evidence: &'a FlowEvidence,
    /// Node ids of the scan run from 1 to this number.
    pub scan_nodes: u32,
}

impl ClaimContext<'_> {
    fn node(&self, r: &NodeRef) -> Result<(), String> {
        if r.scan_id != self.scan_id {
            return Err("the atom cites another scan".into());
        }
        if r.node == 0 || r.node > self.scan_nodes {
            return Err(format!("node {} is not a node of this scan", r.node));
        }
        if !self.evidence.nodes.iter().any(|n| n.node == r.node) {
            return Err(format!("node {} is not in this finding's slice", r.node));
        }
        Ok(())
    }

    fn witness(&self, w: &str) -> Result<(), String> {
        if w == self.evidence.witness {
            Ok(())
        } else {
            Err("the atom cites another witness".into())
        }
    }

    fn class(&self, class: hunterkai_core::VulnClass) -> Result<(), String> {
        if class == self.finding.class {
            Ok(())
        } else {
            Err("the class is not the finding's class".into())
        }
    }

    fn complete(&self) -> Result<(), String> {
        if self.finding.region_complete && self.evidence.incomplete_regions == 0 {
            Ok(())
        } else {
            Err("the chop is not fully analysed".into())
        }
    }

    fn check(&self, role: JudgeRole, atom: &ClaimAtom) -> Result<(), String> {
        match atom {
            ClaimAtom::Flows {
                source,
                sink,
                class,
                witness,
            } => {
                self.node(source)?;
                self.node(sink)?;
                self.witness(witness)?;
                self.class(*class)?;
                if source.node != self.evidence.source_node {
                    return Err(format!("node {} is not the witness's source", source.node));
                }
                if sink.node != self.evidence.sink_node {
                    return Err(format!("node {} is not the witness's sink", sink.node));
                }
                Ok(())
            }
            ClaimAtom::SourceControlled { source, spec_atom } => {
                self.node(source)?;
                if source.node != self.evidence.source_node {
                    return Err(format!("node {} is not the witness's source", source.node));
                }
                let used = self.finding.atoms.iter().find(|a| {
                    a.id == *spec_atom && matches!(a.role, AtomRole::Source | AtomRole::ParamSource)
                });
                match used.map(|a| a.origin) {
                    Some(AtomOrigin::Builtin) => Ok(()),
                    Some(AtomOrigin::Heuristic) => {
                        Err("the source atom is a naming heuristic, not a hand-written atom".into())
                    }
                    Some(AtomOrigin::User) => Err("the source atom is not an accepted atom".into()),
                    Some(AtomOrigin::Drafted | AtomOrigin::Proposed | AtomOrigin::Witnessed) => {
                        Err("the source atom is not a reviewed, hand-written atom".into())
                    }
                    None => Err("the spec atom is not a source of this finding".into()),
                }
            }
            ClaimAtom::ReachesPosition { sink, position } => {
                self.node(sink)?;
                if sink.node != self.evidence.sink_node {
                    return Err(format!("node {} is not the witness's sink", sink.node));
                }
                let landed = self.evidence.position;
                let required = self.evidence.sink_position;
                let ok = Some(*position) == landed
                    || (landed.is_none() && *position == required.unwrap_or(SinkPosition::Any))
                    || (*position == SinkPosition::Any
                        && matches!(required, None | Some(SinkPosition::Any)));
                if ok {
                    Ok(())
                } else {
                    Err("the engine derived a different position for the tainted data".into())
                }
            }
            ClaimAtom::NoClassSanitizer { witness, class } => {
                self.witness(witness)?;
                self.class(*class)?;
                self.complete()?;
                let clean = match &self.evidence.class_sanitizers {
                    Some(found) => found.calls.is_empty(),
                    // The scan did not record which of them concern the class.
                    None => self.finding.sanitizers_on_chop.is_empty(),
                };
                if clean {
                    Ok(())
                } else {
                    Err("a sanitizer is applied on the chop".into())
                }
            }
            ClaimAtom::Unguarded { witness, .. } => {
                self.witness(witness)?;
                self.complete()?;
                match self.guarded_chop() {
                    None => Ok(()),
                    Some(reason) => Err(reason),
                }
            }
            ClaimAtom::PathFeasible { witness, .. } => {
                self.witness(witness)?;
                Err(
                    "no solver checks path conditions in this version; the claim is recorded"
                        .into(),
                )
            }
            ClaimAtom::PolicyViolation { route, .. } => {
                self.node(route)?;
                Err("no policy atom is accepted for this scan".into())
            }
            ClaimAtom::NeutralizerAt { node, mechanism } => {
                if role != JudgeRole::Skeptic {
                    return Err("only a skeptic may claim a neutralizer".into());
                }
                self.node(node)?;
                match self.certify(node.node, mechanism) {
                    ObjectionState::Disputed(d) => Err(format!(
                        "{DISPUTED}: {}; the finding stays listed",
                        d.reason
                    )),
                    _ => Ok(()),
                }
            }
            ClaimAtom::Decline { .. } => Err("a decline is recorded; it supports no tier".into()),
            ClaimAtom::JudgementNote { .. } => {
                Err("a judgement note is recorded; it supports no tier".into())
            }
        }
    }

    /// What a skeptic's atoms amount to: the first `neutralizer_at` that cites a node of this
    /// finding's slice, certified or disputed ([`Self::certify`]); `Refused` when every
    /// `neutralizer_at` cites another node; `None` without one. A pure function of the atoms, the
    /// record and its evidence.
    pub fn objection_state(&self, atoms: &[ClaimAtom]) -> ObjectionState {
        let mut refused = false;
        for atom in atoms {
            let ClaimAtom::NeutralizerAt { node, mechanism } = atom else {
                continue;
            };
            if self.node(node).is_err() {
                refused = true;
                continue;
            }
            return self.certify(node.node, mechanism);
        }
        if refused {
            ObjectionState::Refused
        } else {
            ObjectionState::None
        }
    }

    /// Certify an objection at `node`, a node of this finding's slice: `Certified` when the
    /// engine's own facts and models show the cited guard or sanitizer stops the flow for the
    /// finding's class, `Disputed` (with the condition that failed) otherwise.
    ///
    /// * `guard`: the node is a guard node, its check carries a recorded control fact (its
    ///   result decides whether the sink runs), and the engine's check models accept the check
    ///   as excluding the class;
    /// * `sanitizer`: the node is a sanitizer or a step of the witness, its call's result carries
    ///   the value to the sink, and the engine's models accept the call as a sanitizer for the
    ///   class;
    /// * `source-not-controlled`, `sink-not-dangerous` and any other name: never certified.
    pub fn certify(&self, node: u32, mechanism: &str) -> ObjectionState {
        let role = self.evidence.role_of(node).unwrap_or(NodeRole::Step);
        let class = self.finding.class.id();
        let failed = match ObjectionMechanism::parse(mechanism) {
            Some(ObjectionMechanism::Guard) => {
                let facts = self.evidence.guard(node);
                if role != NodeRole::Guard {
                    Some(format!(
                        "the cited node is {}, not a check on the chop",
                        role_phrase(role)
                    ))
                } else if !facts.is_some_and(|g| g.decides_sink) {
                    Some(
                        "no recorded fact shows that this check decides whether the sink runs"
                            .into(),
                    )
                } else if !facts.is_some_and(|g| g.excludes.contains(&self.finding.class)) {
                    Some(format!(
                        "the engine's check models do not accept this check for {class}"
                    ))
                } else {
                    None
                }
            }
            Some(ObjectionMechanism::Sanitizer) => {
                let facts = self.evidence.sanitizer(node);
                if !matches!(role, NodeRole::Sanitizer | NodeRole::Step) {
                    Some(format!(
                        "the cited node is {}, not a call on the path",
                        role_phrase(role)
                    ))
                } else if !facts.is_some_and(|s| s.carries_value) {
                    Some(
                        "no recorded fact shows that this call's result carries the value to the \
                         sink"
                            .into(),
                    )
                } else if !facts.is_some_and(|s| s.accepted_for.contains(&self.finding.class)) {
                    Some(format!(
                        "the engine's models do not accept this call as a sanitizer for {class}"
                    ))
                } else {
                    None
                }
            }
            Some(ObjectionMechanism::SourceNotControlled) => {
                Some("no engine fact can certify that a source is not controlled".into())
            }
            Some(ObjectionMechanism::SinkNotDangerous) => {
                Some("no engine fact can certify that a sink is not dangerous".into())
            }
            None => Some(format!(
                "the mechanism is none of {}",
                ObjectionMechanism::ALL
                    .map(ObjectionMechanism::name)
                    .join(", ")
            )),
        };
        let mut dispute = Dispute {
            node,
            role,
            mechanism: mechanism.to_string(),
            reason: String::new(),
            site: self.site_of(node, role),
            what: self.what_of(node, role),
        };
        match failed {
            None => {
                dispute.reason = match ObjectionMechanism::parse(mechanism) {
                    Some(ObjectionMechanism::Sanitizer) => format!(
                        "the call's result carries the value to the sink, and the engine's \
                         models accept it as a sanitizer for {class}"
                    ),
                    _ => format!(
                        "a recorded control fact shows that the check decides whether the sink \
                         runs, and the engine's check models accept it for {class}"
                    ),
                };
                ObjectionState::Certified(dispute)
            }
            Some(reason) => {
                dispute.reason = reason;
                ObjectionState::Disputed(dispute)
            }
        }
    }

    /// The position of a node in the slice, which lists the witness steps the record lists, then
    /// the sanitizers, then the guards.
    fn position(&self, node: u32) -> Option<usize> {
        self.evidence.nodes.iter().position(|n| n.node == node)
    }

    /// Where a node of the slice is: a witness step's place, or the first located site of a
    /// guard's check.
    fn site_of(&self, node: u32, role: NodeRole) -> Option<Location> {
        match role {
            NodeRole::Source | NodeRole::Step | NodeRole::Sink => self
                .position(node)
                .and_then(|at| self.finding.witness.get(at))
                .map(|step| step.location.clone()),
            NodeRole::Guard => self
                .evidence
                .guard(node)
                .and_then(|g| g.sites.first())
                .cloned(),
            NodeRole::Sanitizer => None,
        }
    }

    /// The guard or sanitizer a node stands for, as the record lists it.
    fn what_of(&self, node: u32, role: NodeRole) -> Option<String> {
        let at = self.position(node)?;
        let steps = self.finding.witness.len();
        let sanitizers = self.finding.sanitizers_on_chop.len();
        match role {
            NodeRole::Sanitizer => at
                .checked_sub(steps)
                .and_then(|i| self.finding.sanitizers_on_chop.get(i))
                .map(|id| format!("sanitizer `{id}`")),
            NodeRole::Guard => at
                .checked_sub(steps + sanitizers)
                .and_then(|i| self.finding.guards_on_chop.get(i))
                .map(|g| format!("guard: {g}")),
            NodeRole::Source | NodeRole::Step | NodeRole::Sink => None,
        }
    }

    /// Why the finding cannot be raised while its chop holds checks: `None` on a chop without
    /// any; otherwise the engine's reason, naming the first located check (by path and
    /// position) when the flow analysis located one.
    pub fn guarded_chop(&self) -> Option<String> {
        if self.finding.guards_on_chop.is_empty() {
            return None;
        }
        let first = self
            .evidence
            .guards
            .iter()
            .flat_map(|g| &g.sites)
            .min_by(|a, b| {
                (&a.path, a.span.start_line, a.span.start_col).cmp(&(
                    &b.path,
                    b.span.start_line,
                    b.span.start_col,
                ))
            });
        Some(match first {
            Some(site) => format!("{GUARDED_CHOP} (first at {})", place_text(site)),
            None => GUARDED_CHOP.to_string(),
        })
    }

    /// The hunter's outcome of one submission: `not_judged` keeps the candidate, with its
    /// reason; atoms give [`hunter_outcome`] for this finding's chop.
    pub fn hunter_outcome(&self, base: Outcome, s: &Submission) -> Outcome {
        match s.not_judged {
            Some(reason) => not_judged_outcome(base, reason),
            None => hunter_outcome(
                base,
                &s.judge,
                &s.atoms,
                &s.checks,
                !self.finding.guards_on_chop.is_empty(),
            ),
        }
    }

    /// True when the hunter's atoms would raise the finding but for the checks on its chop: the
    /// guarded-chop requirement alone kept it a candidate. An `unguarded` atom the checks alone
    /// refused ([`Self::refused_only_for_checks`]) counts as it would on a chop without them; one
    /// refused for any other reason still keeps the claim from a raise.
    pub fn held_by_guards(&self, base: Outcome, s: &Submission) -> bool {
        if s.not_judged.is_some() || self.finding.guards_on_chop.is_empty() {
            return false;
        }
        let without_checks: Vec<AtomCheck> = s
            .atoms
            .iter()
            .zip(&s.checks)
            .map(|(atom, check)| {
                if !check.verified && self.refused_only_for_checks(atom) {
                    AtomCheck {
                        index: check.index,
                        verified: true,
                        reason: None,
                    }
                } else {
                    check.clone()
                }
            })
            .collect();
        hunter_outcome(base, &s.judge, &s.atoms, &without_checks, false).0 != base.0
            && hunter_outcome(base, &s.judge, &s.atoms, &s.checks, true).0 == base.0
    }

    /// True for an `unguarded` atom whose only failure is the checks on the chop: it cites the
    /// witness, the chop is fully analysed, and the chop holds checks ([`Self::guarded_chop`]).
    fn refused_only_for_checks(&self, atom: &ClaimAtom) -> bool {
        match atom {
            ClaimAtom::Unguarded { witness, .. } => {
                self.witness(witness).is_ok()
                    && self.complete().is_ok()
                    && self.guarded_chop().is_some()
            }
            _ => false,
        }
    }

    /// The tier the engine records for the finding from its submissions: the hunter's outcome,
    /// unless the skeptic made an objection the engine certified.
    pub fn outcome(
        &self,
        base: Outcome,
        hunter: Option<&Submission>,
        skeptic: Option<&Submission>,
    ) -> Outcome {
        let hunter = hunter.map(|s| self.hunter_outcome(base, s));
        let objection = skeptic
            .filter(|s| s.not_judged.is_none())
            .map_or(ObjectionState::None, |s| self.objection_state(&s.atoms));
        combine(base, hunter, &objection)
    }

    /// Check every atom, in order.
    pub fn check_atoms(&self, role: JudgeRole, atoms: &[ClaimAtom]) -> Vec<AtomCheck> {
        atoms
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let r = self.check(role, a);
                AtomCheck {
                    index: u32::try_from(i).unwrap_or(u32::MAX),
                    verified: r.is_ok(),
                    reason: r.err(),
                }
            })
            .collect()
    }
}

/// The kind of an atom, for the load-bearing set.
fn kind(atom: &ClaimAtom) -> &'static str {
    match atom {
        ClaimAtom::Flows { .. } => "flows",
        ClaimAtom::SourceControlled { .. } => "source_controlled",
        ClaimAtom::ReachesPosition { .. } => "reaches_position",
        ClaimAtom::NoClassSanitizer { .. } => "no_class_sanitizer",
        ClaimAtom::Unguarded { .. } => "unguarded",
        ClaimAtom::PathFeasible { .. } => "path_feasible",
        ClaimAtom::PolicyViolation { .. } => "policy_violation",
        ClaimAtom::NeutralizerAt { .. } => "neutralizer_at",
        ClaimAtom::Decline { .. } => "decline",
        ClaimAtom::JudgementNote { .. } => "judgement_note",
    }
}

/// How the reasons of an objection the engine could not certify begin.
pub const DISPUTED: &str = "recorded as a dispute; the engine could not certify the objection";

/// Why a finding whose chop holds a check stays a candidate (the `unguarded` atom's reason).
pub const GUARDED_CHOP: &str = "the chop holds checks the engine cannot rule out as guards";

/// Atoms every Validated (or agent-observed) finding needs, verified.
pub const LOAD_BEARING: [&str; 4] = [
    "flows",
    "source_controlled",
    "reaches_position",
    "no_class_sanitizer",
];

/// Atoms that never support a tier and whose failure to verify blocks nothing.
fn judgement_only(atom: &ClaimAtom) -> bool {
    matches!(
        atom,
        ClaimAtom::JudgementNote { .. }
            | ClaimAtom::PathFeasible { .. }
            | ClaimAtom::Decline { .. }
    )
}

/// A tier and its first blocking cause.
pub type Outcome = (Tier, Option<BlockingCause>);

/// The outcome of a hunter's atoms for a finding whose scan tier is `base`: raised when every
/// load-bearing atom verified, no other atom failed, no atom declined and, when the finding's chop
/// holds checks (`guarded`), `unguarded` verified too; otherwise a candidate still, with blocking
/// cause `judge-unconfirmed` (judged, not raised).
pub fn hunter_outcome(
    base: Outcome,
    judge: &Judge,
    atoms: &[ClaimAtom],
    checks: &[AtomCheck],
    guarded: bool,
) -> Outcome {
    if base.0 != Tier::Candidate {
        return base;
    }
    let unconfirmed = (Tier::Candidate, Some(BlockingCause::JudgeUnconfirmed));
    if atoms.iter().any(|a| matches!(a, ClaimAtom::Decline { .. })) {
        return unconfirmed;
    }
    let mut verified: BTreeSet<&str> = BTreeSet::new();
    let mut failed = false;
    for (atom, check) in atoms.iter().zip(checks) {
        if check.verified {
            verified.insert(kind(atom));
        } else if !judgement_only(atom) {
            failed = true;
        }
    }
    let complete = LOAD_BEARING.iter().all(|k| verified.contains(k));
    let unguarded = !guarded || verified.contains("unguarded");
    if complete && !failed && unguarded {
        match judge.kind {
            JudgeKind::Byok => (Tier::Validated, None),
            JudgeKind::Agent => (Tier::AgentObserved, None),
        }
    } else {
        unconfirmed
    }
}

/// The outcome of a `not_judged` submission.
pub fn not_judged_outcome(base: Outcome, reason: NotJudged) -> Outcome {
    if base.0 != Tier::Candidate {
        return base;
    }
    let cause = match reason {
        NotJudged::Budget => BlockingCause::Budget,
        _ => BlockingCause::NotJudged,
    };
    (Tier::Candidate, Some(cause))
}

/// The tier recorded for a finding: Unresolved (blocking cause `judge-objection`) when the engine
/// certified a skeptic's objection, otherwise the hunter's outcome (a disputed or refused
/// objection changes nothing).
pub fn combine(base: Outcome, hunter: Option<Outcome>, objection: &ObjectionState) -> Outcome {
    if base.0 != Tier::Candidate {
        return base;
    }
    if matches!(objection, ObjectionState::Certified(_)) {
        return (Tier::Unresolved, Some(BlockingCause::JudgeObjection));
    }
    hunter.unwrap_or(base)
}

/// The hand-written source atoms a `source_controlled` atom may cite for a finding: its built-in
/// atoms of role `source` or `param-source`, in record order, each once.
pub fn claimable_sources(finding: &Finding) -> Vec<&str> {
    let mut ids: Vec<&str> = Vec::new();
    for a in &finding.atoms {
        if matches!(a.role, AtomRole::Source | AtomRole::ParamSource)
            && a.origin == AtomOrigin::Builtin
            && !ids.contains(&a.id.as_str())
        {
            ids.push(a.id.as_str());
        }
    }
    ids
}

/// The position a `reaches_position` atom names for this evidence to verify: where string
/// building placed the tainted data, else the position the sink atom requires, else `any`.
pub fn claimable_position(evidence: &FlowEvidence) -> SinkPosition {
    evidence
        .position
        .or(evidence.sink_position)
        .unwrap_or(SinkPosition::Any)
}

/// The finding with this display id, in a list in display-id order.
fn finding_by_id<'a>(findings: &'a [Finding], id: &str) -> Option<&'a Finding> {
    findings
        .binary_search_by(|f| display_order(&f.id, id))
        .ok()
        .and_then(|at| findings.get(at))
        .filter(|f| f.id == id)
        .or_else(|| findings.iter().find(|f| f.id == id))
}

/// The skeptic objections of a run's findings that cite a node of the finding's slice, certified
/// (the finding is Unresolved) or disputed (it stays listed), located for the reports: a witness
/// step's place or a guard's first located check, and the guard or sanitizer the node stands for.
/// In display-id order.
pub fn objections(
    scan_id: &str,
    findings: &[Finding],
    evidence: &RunEvidence,
    judgements: &Judgements,
) -> Vec<Objection> {
    let mut out = Vec::new();
    for (id, judged) in &judgements.findings {
        let Some(skeptic) = judged.skeptic.as_ref().filter(|s| s.not_judged.is_none()) else {
            continue;
        };
        let (Some(finding), Some(ev)) = (finding_by_id(findings, id), evidence.flow(id)) else {
            continue;
        };
        let ctx = ClaimContext {
            scan_id,
            finding,
            evidence: ev,
            scan_nodes: evidence.nodes,
        };
        let (certified, d) = match ctx.objection_state(&skeptic.atoms) {
            ObjectionState::Certified(d) => (true, d),
            ObjectionState::Disputed(d) => (false, d),
            ObjectionState::None | ObjectionState::Refused => continue,
        };
        out.push(Objection {
            certified,
            reason: d.reason,
            finding: id.clone(),
            node: d.node,
            role: node_role_name(d.role),
            location: d.site,
            what: d.what,
            mechanism: d.mechanism,
        });
    }
    out.sort_by(|a, b| display_order(&a.finding, &b.finding));
    out
}

/// Re-derive judgements recorded under an older version of the outcome rules: re-check every
/// judged submission's atoms against the stored evidence and recompute each tier, then mark them
/// current. Nothing a judge submitted changes; only the engine's checks and tiers do. Judgements
/// already current are left as they are.
pub fn upgrade_judgements(
    scan_id: &str,
    findings: &[Finding],
    evidence: &RunEvidence,
    judgements: &mut Judgements,
) {
    if judgements.version >= JUDGEMENTS_VERSION {
        return;
    }
    for (id, judged) in &mut judgements.findings {
        let (Some(finding), Some(ev)) = (finding_by_id(findings, id), evidence.flow(id)) else {
            continue;
        };
        let ctx = ClaimContext {
            scan_id,
            finding,
            evidence: ev,
            scan_nodes: evidence.nodes,
        };
        for s in [judged.hunter.as_mut(), judged.skeptic.as_mut()]
            .into_iter()
            .flatten()
        {
            if s.not_judged.is_none() {
                s.checks = ctx.check_atoms(s.judge.role, &s.atoms);
            }
        }
        let base = (finding.tier, finding.blocking_cause);
        (judged.tier, judged.blocking_cause) =
            ctx.outcome(base, judged.hunter.as_ref(), judged.skeptic.as_ref());
    }
    judgements.version = JUDGEMENTS_VERSION;
}

fn node_role_name(role: NodeRole) -> &'static str {
    match role {
        NodeRole::Source => "source",
        NodeRole::Step => "step",
        NodeRole::Sink => "sink",
        NodeRole::Guard => "guard",
        NodeRole::Sanitizer => "sanitizer",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{NodeRole, SliceNode};
    use hunterkai_core::atoms::DeclineReason;
    use hunterkai_core::record::{AtomUse, Location};
    use hunterkai_core::{ClaimType, Disposition, Severity, VulnClass};

    fn finding() -> Finding {
        Finding {
            id: "HK-0002".into(),
            occurrence_id: "hk1-000000000000000000000002".into(),
            rule_id: "py.sql-injection".into(),
            class: VulnClass::SqlInjection,
            cwe: vec![89],
            severity: Severity::Critical,
            claim_type: ClaimType::Flow,
            tier: Tier::Candidate,
            blocking_cause: None,
            edge_tier: None,
            title: String::new(),
            message: String::new(),
            location: Location::default(),
            source: None,
            witness: vec![],
            atoms: vec![
                AtomUse {
                    id: "py.src".into(),
                    role: AtomRole::Source,
                    origin: AtomOrigin::Builtin,
                    provenance: None,
                },
                AtomUse {
                    id: "py.heur".into(),
                    role: AtomRole::Source,
                    origin: AtomOrigin::Heuristic,
                    provenance: None,
                },
            ],
            guards_on_chop: vec![],
            sanitizers_on_chop: vec![],
            cone_signature: "cone1-x".into(),
            region_complete: true,
            path_condition: Default::default(),
            attempt: Default::default(),
            disposition: Disposition::Open,
            alt_witnesses: 0,
            other_sources: vec![],
            fix_note: String::new(),
            precision: String::new(),
            secret: None,
            scope: Default::default(),
        }
    }

    fn evidence() -> FlowEvidence {
        FlowEvidence {
            id: "HK-0002".into(),
            occurrence_id: "hk1-000000000000000000000002".into(),
            witness: "w-2".into(),
            nodes: vec![
                SliceNode {
                    node: 4,
                    role: NodeRole::Source,
                    label: String::new(),
                },
                SliceNode {
                    node: 5,
                    role: NodeRole::Step,
                    label: String::new(),
                },
                SliceNode {
                    node: 6,
                    role: NodeRole::Sink,
                    label: String::new(),
                },
            ],
            source_node: 4,
            sink_node: 6,
            position: Some(SinkPosition::QueryText),
            sink_position: Some(SinkPosition::QueryText),
            text: String::new(),
            text_truncated: false,
            unresolved_calls: vec![],
            incomplete_regions: 0,
            guards: vec![],
            sanitizers: vec![],
            class_sanitizers: None,
        }
    }

    fn r(node: u32) -> NodeRef {
        NodeRef {
            scan_id: "s-1".into(),
            node,
        }
    }

    fn full_claim() -> Vec<ClaimAtom> {
        vec![
            ClaimAtom::Flows {
                source: r(4),
                sink: r(6),
                class: VulnClass::SqlInjection,
                witness: "w-2".into(),
            },
            ClaimAtom::SourceControlled {
                source: r(4),
                spec_atom: "py.src".into(),
            },
            ClaimAtom::ReachesPosition {
                sink: r(6),
                position: SinkPosition::QueryText,
            },
            ClaimAtom::NoClassSanitizer {
                witness: "w-2".into(),
                class: VulnClass::SqlInjection,
            },
        ]
    }

    fn judge(kind: JudgeKind, role: JudgeRole) -> Judge {
        Judge {
            kind,
            role,
            provider: None,
            model: None,
            prompt: None,
        }
    }

    #[test]
    fn a_fully_verified_hunter_claim_validates() {
        let (f, e) = (finding(), evidence());
        let ctx = ClaimContext {
            scan_id: "s-1",
            finding: &f,
            evidence: &e,
            scan_nodes: 10,
        };
        let atoms = full_claim();
        let checks = ctx.check_atoms(JudgeRole::Hunter, &atoms);
        assert!(checks.iter().all(|c| c.verified), "{checks:?}");
        let base = (Tier::Candidate, None);
        let byok = judge(JudgeKind::Byok, JudgeRole::Hunter);
        assert_eq!(
            hunter_outcome(base, &byok, &atoms, &checks, false),
            (Tier::Validated, None)
        );
        let agent = judge(JudgeKind::Agent, JudgeRole::Hunter);
        assert_eq!(
            hunter_outcome(base, &agent, &atoms, &checks, false),
            (Tier::AgentObserved, None)
        );
        // Only a candidate can be raised.
        let plausible = (Tier::Plausible, Some(BlockingCause::WeakEdge));
        assert_eq!(
            hunter_outcome(plausible, &byok, &atoms, &checks, false),
            plausible
        );
    }

    /// A finding whose source is a handler parameter a decorator rule made a source, with the
    /// atoms the flow analysis records for it: the rule under its own role and as the parameter
    /// source, a decorator rule that only typed a parameter, a type rule and the sink.
    fn typed_parameter_finding() -> Finding {
        let mut f = finding();
        f.atoms = vec![
            AtomUse {
                id: "py.web.route".into(),
                role: AtomRole::Decorator,
                origin: AtomOrigin::Builtin,
                provenance: None,
            },
            AtomUse {
                id: "py.web.route".into(),
                role: AtomRole::ParamSource,
                origin: AtomOrigin::Builtin,
                provenance: None,
            },
            AtomUse {
                id: "py.web.typed-only".into(),
                role: AtomRole::Decorator,
                origin: AtomOrigin::Builtin,
                provenance: None,
            },
            AtomUse {
                id: "py.web.type.app".into(),
                role: AtomRole::Type,
                origin: AtomOrigin::Builtin,
                provenance: None,
            },
            AtomUse {
                id: "py.db.execute".into(),
                role: AtomRole::Sink,
                origin: AtomOrigin::Builtin,
                provenance: None,
            },
            AtomUse {
                id: "py.param-names".into(),
                role: AtomRole::ParamSource,
                origin: AtomOrigin::Heuristic,
                provenance: None,
            },
        ];
        f
    }

    fn source_controlled(node: u32, spec_atom: &str) -> ClaimAtom {
        ClaimAtom::SourceControlled {
            source: r(node),
            spec_atom: spec_atom.into(),
        }
    }

    #[test]
    fn a_rule_that_made_a_handler_parameter_a_source_verifies_as_its_source() {
        let (f, e) = (typed_parameter_finding(), evidence());
        let ctx = ClaimContext {
            scan_id: "s-1",
            finding: &f,
            evidence: &e,
            scan_nodes: 10,
        };
        let mut atoms = full_claim();
        atoms[1] = source_controlled(4, "py.web.route");
        let checks = ctx.check_atoms(JudgeRole::Hunter, &atoms);
        assert!(checks.iter().all(|c| c.verified), "{checks:?}");
        let base = (Tier::Candidate, None);
        let agent = judge(JudgeKind::Agent, JudgeRole::Hunter);
        assert_eq!(
            hunter_outcome(base, &agent, &atoms, &checks, false),
            (Tier::AgentObserved, None)
        );
        let byok = judge(JudgeKind::Byok, JudgeRole::Hunter);
        assert_eq!(
            hunter_outcome(base, &byok, &atoms, &checks, false),
            (Tier::Validated, None)
        );
    }

    #[test]
    fn forged_source_claims_on_a_typed_parameter_are_rejected() {
        let (f, e) = (typed_parameter_finding(), evidence());
        let ctx = ClaimContext {
            scan_id: "s-1",
            finding: &f,
            evidence: &e,
            scan_nodes: 10,
        };
        let forged = [
            // A decorator rule that only typed a parameter is not a source.
            ("py.web.typed-only", 4, "not a source of this finding"),
            // Nor is a type rule, the sink or an atom the finding does not use.
            ("py.web.type.app", 4, "not a source of this finding"),
            ("py.db.execute", 4, "not a source of this finding"),
            ("py.web.other-route", 4, "not a source of this finding"),
            // A naming heuristic stays a heuristic.
            ("py.param-names", 4, "heuristic"),
            // The real source rule, cited at a node that is not the witness's source.
            ("py.web.route", 5, "not the witness's source"),
        ];
        for (spec_atom, node, reason) in forged {
            let atoms = [source_controlled(node, spec_atom)];
            let checks = ctx.check_atoms(JudgeRole::Hunter, &atoms);
            assert!(!checks[0].verified, "{spec_atom}");
            let got = checks[0].reason.as_deref().unwrap_or("");
            assert!(got.contains(reason), "{spec_atom}: {got}");
            // With every other load-bearing atom verified, the finding is still not raised: it
            // stays a candidate the judge could not confirm.
            let mut claim = full_claim();
            claim[1] = source_controlled(node, spec_atom);
            let checks = ctx.check_atoms(JudgeRole::Hunter, &claim);
            let agent = judge(JudgeKind::Agent, JudgeRole::Hunter);
            assert_eq!(
                hunter_outcome((Tier::Candidate, None), &agent, &claim, &checks, false),
                (Tier::Candidate, Some(BlockingCause::JudgeUnconfirmed)),
                "{spec_atom}"
            );
        }

        // Without its parameter-source entry (a record written before the rule was listed as a
        // source), the decorator role alone never verifies.
        let mut old = typed_parameter_finding();
        old.atoms.retain(|a| a.role != AtomRole::ParamSource);
        let ctx = ClaimContext {
            scan_id: "s-1",
            finding: &old,
            evidence: &e,
            scan_nodes: 10,
        };
        let checks = ctx.check_atoms(JudgeRole::Hunter, &[source_controlled(4, "py.web.route")]);
        assert!(!checks[0].verified);
    }

    #[test]
    fn foreign_and_unknown_nodes_are_rejected() {
        let (f, e) = (finding(), evidence());
        let ctx = ClaimContext {
            scan_id: "s-1",
            finding: &f,
            evidence: &e,
            scan_nodes: 10,
        };
        let atoms = vec![
            ClaimAtom::SourceControlled {
                source: r(99),
                spec_atom: "py.src".into(),
            },
            ClaimAtom::SourceControlled {
                source: r(8),
                spec_atom: "py.src".into(),
            },
            ClaimAtom::SourceControlled {
                source: NodeRef {
                    scan_id: "s-2".into(),
                    node: 4,
                },
                spec_atom: "py.src".into(),
            },
            ClaimAtom::SourceControlled {
                source: r(4),
                spec_atom: "py.heur".into(),
            },
            ClaimAtom::ReachesPosition {
                sink: r(6),
                position: SinkPosition::Argv,
            },
        ];
        let checks = ctx.check_atoms(JudgeRole::Hunter, &atoms);
        assert!(checks.iter().all(|c| !c.verified));
        let reasons: Vec<&str> = checks.iter().filter_map(|c| c.reason.as_deref()).collect();
        assert!(reasons[0].contains("not a node of this scan"));
        assert!(reasons[1].contains("not in this finding's slice"));
        assert!(reasons[2].contains("another scan"));
        assert!(reasons[3].contains("heuristic"));
        assert!(reasons[4].contains("different position"));
    }

    #[test]
    fn judgement_only_atoms_never_validate() {
        let (f, e) = (finding(), evidence());
        let ctx = ClaimContext {
            scan_id: "s-1",
            finding: &f,
            evidence: &e,
            scan_nodes: 10,
        };
        let byok = judge(JudgeKind::Byok, JudgeRole::Hunter);
        let base = (Tier::Candidate, None);
        let notes = vec![
            ClaimAtom::JudgementNote {
                code: "exploitable".into(),
            },
            ClaimAtom::PathFeasible {
                witness: "w-2".into(),
                condition: "always".into(),
            },
        ];
        let checks = ctx.check_atoms(JudgeRole::Hunter, &notes);
        assert_eq!(
            hunter_outcome(base, &byok, &notes, &checks, false),
            (Tier::Candidate, Some(BlockingCause::JudgeUnconfirmed))
        );

        // Load-bearing atoms plus judgement notes still validate; plus a failed atom does not.
        let mut with_note = full_claim();
        with_note.push(ClaimAtom::JudgementNote { code: "x".into() });
        let checks = ctx.check_atoms(JudgeRole::Hunter, &with_note);
        assert_eq!(
            hunter_outcome(base, &byok, &with_note, &checks, false).0,
            Tier::Validated
        );
        let mut with_bad = full_claim();
        with_bad.push(ClaimAtom::NeutralizerAt {
            node: r(5),
            mechanism: "escape".into(),
        });
        let checks = ctx.check_atoms(JudgeRole::Hunter, &with_bad);
        assert_eq!(
            hunter_outcome(base, &byok, &with_bad, &checks, false),
            (Tier::Candidate, Some(BlockingCause::JudgeUnconfirmed))
        );

        // A decline is a judgement: the candidate was judged and not raised.
        let decline = vec![ClaimAtom::Decline {
            reason: DeclineReason::InsufficientContext,
        }];
        let checks = ctx.check_atoms(JudgeRole::Hunter, &decline);
        assert_eq!(
            hunter_outcome(base, &byok, &decline, &checks, false),
            (Tier::Candidate, Some(BlockingCause::JudgeUnconfirmed))
        );
    }

    /// Every hunter outcome, for both judge kinds: only a complete, verified claim raises a
    /// candidate; anything else leaves it a candidate with the cause that says why, and no tier
    /// other than Candidate ever changes.
    #[test]
    fn every_hunter_outcome_follows_its_rule_for_both_judge_kinds() {
        let plain = finding();
        let mut guarded = finding();
        guarded.guards_on_chop = vec!["comparison in app.views.search".into()];
        let e = evidence();
        let without = |kind: &str| -> Vec<ClaimAtom> {
            let mut atoms = full_claim();
            atoms.retain(|a| super::kind(a) != kind);
            atoms
        };
        let mut wrong_position = full_claim();
        wrong_position[2] = ClaimAtom::ReachesPosition {
            sink: r(6),
            position: SinkPosition::BindParameter,
        };
        let unguarded_atom = ClaimAtom::Unguarded {
            witness: "w-2".into(),
            guard_kinds: vec![],
        };
        let mut with_unguarded = full_claim();
        with_unguarded.push(unguarded_atom.clone());
        let mut failed_policy = full_claim();
        failed_policy.push(ClaimAtom::PolicyViolation {
            route: r(5),
            policy_atom: "p".into(),
        });
        let decline = vec![ClaimAtom::Decline {
            reason: DeclineReason::NotAVulnerability,
        }];
        let mut decline_with_claims = full_claim();
        decline_with_claims.push(ClaimAtom::Decline {
            reason: DeclineReason::Other,
        });
        let unconfirmed = (Tier::Candidate, Some(BlockingCause::JudgeUnconfirmed));
        // (what, finding, atoms, expected: `None` for raised)
        let cases: Vec<(&str, &Finding, Vec<ClaimAtom>, Option<Outcome>)> = vec![
            ("complete", &plain, full_claim(), None),
            (
                "complete and unguarded",
                &plain,
                with_unguarded.clone(),
                None,
            ),
            // A chop that holds a check: the claim is complete, but `unguarded` cannot verify,
            // so the finding is judged and not raised.
            (
                "complete on a guarded chop",
                &guarded,
                full_claim(),
                Some(unconfirmed),
            ),
            (
                "complete and unguarded on a guarded chop",
                &guarded,
                with_unguarded,
                Some(unconfirmed),
            ),
            (
                "a failed optional atom",
                &plain,
                failed_policy,
                Some(unconfirmed),
            ),
            ("a decline", &plain, decline, Some(unconfirmed)),
            (
                "claims and a decline",
                &plain,
                decline_with_claims,
                Some(unconfirmed),
            ),
        ];
        let mut cases = cases;
        for (what, atoms) in [
            ("no flows", without("flows")),
            ("no source_controlled", without("source_controlled")),
            ("no reaches_position", without("reaches_position")),
            ("no no_class_sanitizer", without("no_class_sanitizer")),
            ("a failed load-bearing atom", wrong_position),
        ] {
            cases.push((what, &plain, atoms, Some(unconfirmed)));
        }
        let certified = ObjectionState::Certified(Dispute {
            node: 5,
            role: NodeRole::Step,
            mechanism: "guard".into(),
            reason: String::new(),
            site: None,
            what: None,
        });
        for (kind, raised) in [
            (JudgeKind::Byok, Tier::Validated),
            (JudgeKind::Agent, Tier::AgentObserved),
        ] {
            let hunter = judge(kind, JudgeRole::Hunter);
            for (what, f, atoms, expected) in &cases {
                let ctx = ClaimContext {
                    scan_id: "s-1",
                    finding: f,
                    evidence: &e,
                    scan_nodes: 10,
                };
                let checks = ctx.check_atoms(JudgeRole::Hunter, atoms);
                let guarded = !f.guards_on_chop.is_empty();
                let got = hunter_outcome((Tier::Candidate, None), &hunter, atoms, &checks, guarded);
                assert_eq!(got, expected.unwrap_or((raised, None)), "{kind:?}: {what}");
                // The hunter's outcome is the recorded tier unless an objection was certified.
                assert_eq!(
                    combine((Tier::Candidate, None), Some(got), &ObjectionState::None),
                    got
                );
                // Only a candidate changes.
                for base in [
                    (Tier::Plausible, Some(BlockingCause::WeakEdge)),
                    // What a complete claim says does not make a held rule a good one.
                    (Tier::Plausible, Some(BlockingCause::HeldRule)),
                    (Tier::MisusePresent, None),
                ] {
                    assert_eq!(hunter_outcome(base, &hunter, atoms, &checks, guarded), base);
                    assert_eq!(combine(base, Some(got), &certified), base);
                }
            }
        }
        // On the guarded chop, the checks alone kept the complete claim from raising.
        let ctx = ClaimContext {
            scan_id: "s-1",
            finding: &guarded,
            evidence: &e,
            scan_nodes: 10,
        };
        let s = submission(JudgeRole::Hunter, full_claim());
        let s = crate::evidence::Submission {
            checks: ctx.check_atoms(JudgeRole::Hunter, &s.atoms),
            ..s
        };
        assert!(ctx.held_by_guards((Tier::Candidate, None), &s));
        let s = submission(JudgeRole::Hunter, without("flows"));
        let s = crate::evidence::Submission {
            checks: ctx.check_atoms(JudgeRole::Hunter, &s.atoms),
            ..s
        };
        assert!(!ctx.held_by_guards((Tier::Candidate, None), &s));
        // An `unguarded` atom the checks alone refuse does not hide them: the complete claim is
        // still held by the checks on its chop.
        let held = |atoms: Vec<ClaimAtom>| {
            let s = submission(JudgeRole::Hunter, atoms);
            let s = crate::evidence::Submission {
                checks: ctx.check_atoms(JudgeRole::Hunter, &s.atoms),
                ..s
            };
            ctx.held_by_guards((Tier::Candidate, None), &s)
        };
        let mut claimed_unguarded = full_claim();
        claimed_unguarded.push(unguarded_atom.clone());
        assert!(held(claimed_unguarded));
        // One refused for another reason would keep the claim from a raise without checks too.
        let mut other_witness = full_claim();
        other_witness.push(ClaimAtom::Unguarded {
            witness: "w-9".into(),
            guard_kinds: vec![],
        });
        assert!(!held(other_witness));
        // On a chop without checks nothing is held by them, with or without `unguarded`.
        let open = ClaimContext {
            scan_id: "s-1",
            finding: &plain,
            evidence: &e,
            scan_nodes: 10,
        };
        let mut claimed_unguarded = full_claim();
        claimed_unguarded.push(unguarded_atom);
        let s = submission(JudgeRole::Hunter, claimed_unguarded);
        let s = crate::evidence::Submission {
            checks: open.check_atoms(JudgeRole::Hunter, &s.atoms),
            ..s
        };
        assert!(!open.held_by_guards((Tier::Candidate, None), &s));
        // Not judged keeps the candidate, with the reason.
        for (reason, cause) in [
            (NotJudged::Budget, BlockingCause::Budget),
            (NotJudged::ProviderError, BlockingCause::NotJudged),
            (NotJudged::Refused, BlockingCause::NotJudged),
            (NotJudged::InvalidOutput, BlockingCause::NotJudged),
            (NotJudged::Timeout, BlockingCause::NotJudged),
            (NotJudged::Cancelled, BlockingCause::NotJudged),
        ] {
            assert_eq!(
                not_judged_outcome((Tier::Candidate, None), reason),
                (Tier::Candidate, Some(cause))
            );
        }
    }

    /// The `unguarded` atom on a chop that holds checks fails with the engine's reason, naming
    /// the first located check when the flow analysis located one.
    #[test]
    fn a_guarded_chop_names_its_first_check() {
        let mut f = finding();
        f.guards_on_chop = vec!["comparison in app.views.search".into()];
        let mut e = evidence();
        let atom = [ClaimAtom::Unguarded {
            witness: "w-2".into(),
            guard_kinds: vec![],
        }];
        let reason = |e: &FlowEvidence| {
            let ctx = ClaimContext {
                scan_id: "s-1",
                finding: &f,
                evidence: e,
                scan_nodes: 10,
            };
            ctx.check_atoms(JudgeRole::Hunter, &atom)[0].reason.clone()
        };
        assert_eq!(reason(&e).as_deref(), Some(GUARDED_CHOP));
        let site = |path: &str, line: u32| Location {
            path: path.into(),
            span: hunterkai_core::Span {
                start_line: line,
                ..Default::default()
            },
            ..Default::default()
        };
        e.guards = vec![crate::evidence::GuardFacts {
            node: 7,
            sites: vec![site("app/views.py", 12), site("app/views.py", 9)],
            decides_sink: false,
            excludes: vec![],
        }];
        assert_eq!(
            reason(&e).as_deref(),
            Some(
                "the chop holds checks the engine cannot rule out as guards (first at \
                 app/views.py:9)"
            )
        );
    }

    #[test]
    fn incomplete_chops_and_sanitizers_block_their_atoms() {
        let mut f = finding();
        f.sanitizers_on_chop = vec!["py.escape".into()];
        let mut e = evidence();
        e.incomplete_regions = 1;
        let ctx = ClaimContext {
            scan_id: "s-1",
            finding: &f,
            evidence: &e,
            scan_nodes: 10,
        };
        let atoms = vec![
            ClaimAtom::NoClassSanitizer {
                witness: "w-2".into(),
                class: VulnClass::SqlInjection,
            },
            ClaimAtom::Unguarded {
                witness: "w-2".into(),
                guard_kinds: vec![],
            },
        ];
        let checks = ctx.check_atoms(JudgeRole::Hunter, &atoms);
        assert_eq!(
            checks[0].reason.as_deref(),
            Some("the chop is not fully analysed")
        );
        assert!(!checks[1].verified);
    }

    #[test]
    fn only_a_sanitizer_for_the_class_refuses_the_claim_that_there_is_none() {
        use crate::evidence::ClassSanitizers;
        let mut f = finding();
        f.sanitizers_on_chop = vec!["py.escape".into()];
        let mut e = evidence();
        let verified = |e: &FlowEvidence| {
            let ctx = ClaimContext {
                scan_id: "s-1",
                finding: &f,
                evidence: e,
                scan_nodes: 10,
            };
            ctx.check_atoms(JudgeRole::Hunter, &full_claim())[3].verified
        };
        // A scan that did not record which sanitizers concern the class.
        assert!(!verified(&e));
        e.class_sanitizers = Some(ClassSanitizers::default());
        assert!(verified(&e));
        e.class_sanitizers = Some(ClassSanitizers {
            calls: vec![hunterkai_flow::SanitizerCall {
                callee: "quote".into(),
                location: Location::default(),
            }],
            omitted: 0,
        });
        assert!(!verified(&e));
    }

    /// A finding whose chop holds one check (node 7) and one sanitizer (node 8), with the
    /// witness's steps at lines 3, 5 and 7, and its evidence. The evidence records no fact
    /// certification needs; the tests add them.
    fn guarded_finding() -> (Finding, FlowEvidence) {
        use hunterkai_core::record::{StepKind, WitnessStep};
        let mut f = finding();
        let step = |line: u32| WitnessStep {
            kind: StepKind::Assign,
            location: Location {
                path: "app/db.py".into(),
                span: hunterkai_core::Span {
                    start_line: line,
                    ..Default::default()
                },
                ..Default::default()
            },
            note: String::new(),
            edge: hunterkai_core::EdgeTier::Strict,
        };
        f.witness = vec![step(3), step(5), step(7)];
        f.sanitizers_on_chop = vec!["py.escape".into()];
        f.guards_on_chop = vec!["comparison in app.db.find".into()];
        let mut e = evidence();
        e.nodes.push(SliceNode {
            node: 8,
            role: NodeRole::Sanitizer,
            label: String::new(),
        });
        e.nodes.push(SliceNode {
            node: 7,
            role: NodeRole::Guard,
            label: String::new(),
        });
        e.guards = vec![crate::evidence::GuardFacts {
            node: 7,
            sites: vec![Location {
                path: "app/db.py".into(),
                span: hunterkai_core::Span {
                    start_line: 4,
                    ..Default::default()
                },
                ..Default::default()
            }],
            decides_sink: false,
            excludes: vec![],
        }];
        (f, e)
    }

    fn neutralizer(node: u32, mechanism: &str) -> Vec<ClaimAtom> {
        vec![ClaimAtom::NeutralizerAt {
            node: r(node),
            mechanism: mechanism.into(),
        }]
    }

    #[test]
    fn not_judged_and_skeptic_outcomes() {
        let base = (Tier::Candidate, None);
        assert_eq!(
            not_judged_outcome(base, NotJudged::Budget),
            (Tier::Candidate, Some(BlockingCause::Budget))
        );
        assert_eq!(
            not_judged_outcome(base, NotJudged::Timeout),
            (Tier::Candidate, Some(BlockingCause::NotJudged))
        );
        let (f, e) = (finding(), evidence());
        let ctx = ClaimContext {
            scan_id: "s-1",
            finding: &f,
            evidence: &e,
            scan_nodes: 10,
        };
        // An objection at a node of the slice that the engine cannot certify is a dispute: the
        // atom is not verified, with the reason, and the hunter's outcome stands.
        let objection = neutralizer(5, "parameterised");
        let checks = ctx.check_atoms(JudgeRole::Skeptic, &objection);
        assert!(!checks[0].verified);
        let reason = checks[0].reason.as_deref().unwrap_or("");
        assert!(reason.starts_with(DISPUTED), "{reason}");
        assert!(reason.contains("the mechanism is none of"), "{reason}");
        assert!(reason.ends_with("the finding stays listed"), "{reason}");
        let state = ctx.objection_state(&objection);
        assert!(matches!(state, ObjectionState::Disputed(_)), "{state:?}");
        for hunter in [Some((Tier::Validated, None)), None] {
            assert_eq!(combine(base, hunter, &state), hunter.unwrap_or(base));
        }
        // An objection at another node is refused and changes nothing.
        let off_chop = neutralizer(9, "guard");
        assert_eq!(ctx.objection_state(&off_chop), ObjectionState::Refused);
        assert_eq!(
            combine(
                base,
                Some((Tier::Validated, None)),
                &ObjectionState::Refused
            ),
            (Tier::Validated, None)
        );
        assert_eq!(ctx.objection_state(&[]), ObjectionState::None);
    }

    /// The engine certifies a guard objection only at a guard node whose check carries a
    /// recorded control fact and that its check models accept for the class; a sanitizer
    /// objection only at a call whose result carries the value and that its models accept for
    /// the class. Every failed condition is a dispute that says which.
    #[test]
    fn an_objection_is_certified_only_by_the_engines_own_facts() {
        let (f, mut e) = guarded_finding();
        let state = |e: &FlowEvidence, node: u32, mechanism: &str| {
            let ctx = ClaimContext {
                scan_id: "s-1",
                finding: &f,
                evidence: e,
                scan_nodes: 10,
            };
            ctx.objection_state(&neutralizer(node, mechanism))
        };
        let disputed = |s: ObjectionState| match s {
            ObjectionState::Disputed(d) => d.reason,
            other => panic!("not a dispute: {other:?}"),
        };

        // As the scan records it today: no control fact, so every guard objection is a dispute.
        assert_eq!(
            disputed(state(&e, 7, "guard")),
            "no recorded fact shows that this check decides whether the sink runs"
        );
        // A guard objection at a node that is not a check on the chop.
        assert_eq!(
            disputed(state(&e, 5, "guard")),
            "the cited node is a step of the witness, not a check on the chop"
        );
        // A control fact, but no check model accepts the check for the class.
        e.guards[0].decides_sink = true;
        assert_eq!(
            disputed(state(&e, 7, "guard")),
            "the engine's check models do not accept this check for sql-injection"
        );
        e.guards[0].excludes = vec![VulnClass::CommandInjection];
        assert!(disputed(state(&e, 7, "guard")).contains("do not accept this check"));
        // Both: certified, located at the check's site, naming the guard.
        e.guards[0].excludes = vec![VulnClass::SqlInjection];
        let ObjectionState::Certified(d) = state(&e, 7, "guard") else {
            panic!("not certified");
        };
        assert_eq!((d.node, d.role), (7, NodeRole::Guard));
        assert_eq!(d.site.map(|s| s.span.start_line), Some(4));
        assert_eq!(d.what.as_deref(), Some("guard: comparison in app.db.find"));
        assert!(d.reason.contains("a recorded control fact"), "{}", d.reason);
        let base = (Tier::Candidate, None);
        assert_eq!(
            combine(base, Some((Tier::Validated, None)), &state(&e, 7, "guard")),
            (Tier::Unresolved, Some(BlockingCause::JudgeObjection))
        );
        // The certified atom verifies.
        let ctx = ClaimContext {
            scan_id: "s-1",
            finding: &f,
            evidence: &e,
            scan_nodes: 10,
        };
        assert!(ctx.check_atoms(JudgeRole::Skeptic, &neutralizer(7, "guard"))[0].verified);
        // The same facts certify nothing under another mechanism.
        assert!(disputed(state(&e, 7, "sanitizer")).contains("not a call on the path"));

        // Sanitizers: the cited call must carry the value and be accepted for the class.
        assert_eq!(
            disputed(state(&e, 8, "sanitizer")),
            "no recorded fact shows that this call's result carries the value to the sink"
        );
        e.sanitizers = vec![crate::evidence::SanitizerFacts {
            node: 8,
            carries_value: true,
            accepted_for: vec![],
        }];
        assert_eq!(
            disputed(state(&e, 8, "sanitizer")),
            "the engine's models do not accept this call as a sanitizer for sql-injection"
        );
        e.sanitizers[0].accepted_for = vec![VulnClass::SqlInjection];
        let ObjectionState::Certified(d) = state(&e, 8, "sanitizer") else {
            panic!("not certified");
        };
        assert_eq!(d.what.as_deref(), Some("sanitizer `py.escape`"));
        assert!(d.reason.contains("carries the value"), "{}", d.reason);

        // The other two mechanisms are always disputes, whatever the facts.
        assert!(disputed(state(&e, 4, "source-not-controlled")).contains("no engine fact"));
        assert!(disputed(state(&e, 6, "sink-not-dangerous")).contains("no engine fact"));
    }

    /// Objections that do not cite a node of this finding's slice are refused with the reason and
    /// object to nothing; a hunter may not object at all.
    #[test]
    fn forged_objections_are_refused() {
        let (f, e) = (finding(), evidence());
        let ctx = ClaimContext {
            scan_id: "s-1",
            finding: &f,
            evidence: &e,
            scan_nodes: 10,
        };
        let neutralizer = |node: NodeRef| ClaimAtom::NeutralizerAt {
            node,
            mechanism: "guard".into(),
        };
        let forged = [
            // A node of the scan, but of another finding's slice.
            (neutralizer(r(8)), "not in this finding's slice"),
            // A node id the scan does not have.
            (neutralizer(r(4_000_000)), "not a node of this scan"),
            (neutralizer(r(0)), "not a node of this scan"),
            // The right node, cited in another scan.
            (
                neutralizer(NodeRef {
                    scan_id: "s-2".into(),
                    node: 5,
                }),
                "another scan",
            ),
        ];
        for (atom, reason) in &forged {
            let atoms = vec![atom.clone()];
            let checks = ctx.check_atoms(JudgeRole::Skeptic, &atoms);
            assert!(!checks[0].verified);
            let got = checks[0].reason.as_deref().unwrap_or("");
            assert!(got.contains(reason), "{atom:?}: {got}");
            assert_eq!(ctx.objection_state(&atoms), ObjectionState::Refused);
        }
        // The first objection on the chop counts, whatever comes before it.
        let mixed = vec![
            forged[0].0.clone(),
            ClaimAtom::JudgementNote {
                code: "no-objection".into(),
            },
            ClaimAtom::NeutralizerAt {
                node: r(6),
                mechanism: "sink-not-dangerous".into(),
            },
        ];
        let ObjectionState::Disputed(d) = ctx.objection_state(&mixed) else {
            panic!("not a dispute");
        };
        assert_eq!((d.node, d.mechanism.as_str()), (6, "sink-not-dangerous"));
        // A skeptic that says it has no objection objects to nothing.
        let none = vec![ClaimAtom::JudgementNote {
            code: "no-objection".into(),
        }];
        assert_eq!(ctx.objection_state(&none), ObjectionState::None);
        // A hunter's neutralizer is refused: it is a failed atom, never an objection.
        let checks = ctx.check_atoms(JudgeRole::Hunter, &[neutralizer(r(5))]);
        assert_eq!(
            checks[0].reason.as_deref(),
            Some("only a skeptic may claim a neutralizer")
        );
    }

    #[test]
    fn claims_cite_the_hand_written_sources_and_the_derived_position() {
        let f = typed_parameter_finding();
        assert_eq!(claimable_sources(&f), vec!["py.web.route"]);
        let mut twice = finding();
        twice.atoms.push(twice.atoms[0].clone());
        assert_eq!(claimable_sources(&twice), vec!["py.src"]);
        let mut e = evidence();
        assert_eq!(claimable_position(&e), SinkPosition::QueryText);
        e.position = None;
        e.sink_position = Some(SinkPosition::ShellString);
        assert_eq!(claimable_position(&e), SinkPosition::ShellString);
        e.sink_position = None;
        assert_eq!(claimable_position(&e), SinkPosition::Any);
        // Whatever it names verifies.
        let ctx = ClaimContext {
            scan_id: "s-1",
            finding: &f,
            evidence: &e,
            scan_nodes: 10,
        };
        let atoms = vec![ClaimAtom::ReachesPosition {
            sink: r(6),
            position: claimable_position(&e),
        }];
        assert!(ctx.check_atoms(JudgeRole::Hunter, &atoms)[0].verified);
    }

    fn submission(role: JudgeRole, atoms: Vec<ClaimAtom>) -> crate::evidence::Submission {
        crate::evidence::Submission {
            judge: judge(JudgeKind::Byok, role),
            atoms,
            not_judged: None,
            checks: vec![],
            usage: None,
            received_at: "2026-11-12T09:30:00Z".into(),
        }
    }

    #[test]
    fn objections_are_located_for_the_reports() {
        use crate::evidence::{JudgedFinding, Judgements, RunEvidence};
        let (f, mut e) = guarded_finding();
        let mut other = finding();
        other.id = "HK-0003".into();
        let mut other_e = evidence();
        other_e.id = "HK-0003".into();
        let objected = |atoms: Vec<ClaimAtom>| JudgedFinding {
            hunter: None,
            skeptic: Some(submission(JudgeRole::Skeptic, atoms)),
            tier: Tier::Candidate,
            blocking_cause: None,
        };
        let findings = vec![f.clone(), other.clone()];
        let run = |e: &FlowEvidence| RunEvidence {
            flows: vec![e.clone(), other_e.clone()],
            nodes: 10,
            ..RunEvidence::default()
        };
        let mut judgements = Judgements::default();

        // A dispute at a witness step: located at the step, with the engine's reason.
        judgements
            .findings
            .insert("HK-0002".into(), objected(neutralizer(5, "guard")));
        let got = objections("s-1", &findings, &run(&e), &judgements);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].finding, "HK-0002");
        assert!(!got[0].certified);
        assert_eq!((got[0].node, got[0].role), (5, "step"));
        assert_eq!(got[0].location.as_ref().map(|l| l.span.start_line), Some(5));
        assert_eq!(got[0].mechanism, "guard");
        assert_eq!(
            got[0].reason,
            "the cited node is a step of the witness, not a check on the chop"
        );

        // A guard node names the guard and is located at its first check site.
        judgements
            .findings
            .insert("HK-0002".into(), objected(neutralizer(7, "guard")));
        let got = objections("s-1", &findings, &run(&e), &judgements);
        assert_eq!(got[0].role, "guard");
        assert!(!got[0].certified);
        assert_eq!(got[0].location.as_ref().map(|l| l.span.start_line), Some(4));
        assert_eq!(
            got[0].what.as_deref(),
            Some("guard: comparison in app.db.find")
        );
        // With the facts that certify it, the same objection is certified.
        e.guards[0].decides_sink = true;
        e.guards[0].excludes = vec![VulnClass::SqlInjection];
        let got = objections("s-1", &findings, &run(&e), &judgements);
        assert!(got[0].certified);

        // Nothing for an objection the engine refused, nor for a skeptic not judged.
        judgements
            .findings
            .insert("HK-0002".into(), objected(neutralizer(9, "guard")));
        let mut not_judged = objected(vec![]);
        if let Some(s) = not_judged.skeptic.as_mut() {
            s.not_judged = Some(NotJudged::Timeout);
        }
        judgements.findings.insert("HK-0003".into(), not_judged);
        assert!(objections("s-1", &findings, &run(&e), &judgements).is_empty());
    }

    /// Judgements recorded under other rules (any objection on the chop makes the finding
    /// Unresolved; a decline is not judged) are re-derived from their atoms: only the engine's
    /// checks and tiers change.
    #[test]
    fn older_judgements_are_re_derived_under_the_current_rules() {
        use crate::evidence::{JudgedFinding, Judgements, RunEvidence};
        let (f, e) = guarded_finding();
        let mut plain = finding();
        plain.id = "HK-0003".into();
        let mut plain_e = evidence();
        plain_e.id = "HK-0003".into();
        let run = RunEvidence {
            flows: vec![e, plain_e],
            nodes: 10,
            ..RunEvidence::default()
        };
        let findings = vec![f, plain];
        let mut judgements = Judgements {
            version: 1,
            ..Judgements::default()
        };
        // An objection the earlier rules accepted.
        judgements.findings.insert(
            "HK-0002".into(),
            JudgedFinding {
                hunter: Some(submission(JudgeRole::Hunter, full_claim())),
                skeptic: Some(submission(JudgeRole::Skeptic, neutralizer(7, "guard"))),
                tier: Tier::Unresolved,
                blocking_cause: Some(BlockingCause::JudgeObjection),
            },
        );
        // A decline the earlier rules called not judged, on a chop without checks.
        let decline = vec![ClaimAtom::Decline {
            reason: DeclineReason::NotAVulnerability,
        }];
        judgements.findings.insert(
            "HK-0003".into(),
            JudgedFinding {
                hunter: Some(submission(JudgeRole::Hunter, decline)),
                skeptic: None,
                tier: Tier::Candidate,
                blocking_cause: Some(BlockingCause::NotJudged),
            },
        );
        let before = judgements.clone();
        upgrade_judgements("s-1", &findings, &run, &mut judgements);
        assert_eq!(judgements.version, JUDGEMENTS_VERSION);
        let guarded = &judgements.findings["HK-0002"];
        // The objection is a dispute now: the finding keeps the hunter's outcome, a candidate
        // judged and not raised.
        assert_eq!(
            (guarded.tier, guarded.blocking_cause),
            (Tier::Candidate, Some(BlockingCause::JudgeUnconfirmed))
        );
        let checks = &guarded
            .skeptic
            .as_ref()
            .map(|s| s.checks.clone())
            .unwrap_or_default();
        assert!(
            checks[0]
                .reason
                .as_deref()
                .unwrap_or("")
                .starts_with(DISPUTED)
        );
        assert_eq!(
            guarded.hunter.as_ref().map(|s| &s.atoms),
            before.findings["HK-0002"].hunter.as_ref().map(|s| &s.atoms)
        );
        let declined = &judgements.findings["HK-0003"];
        assert_eq!(
            (declined.tier, declined.blocking_cause),
            (Tier::Candidate, Some(BlockingCause::JudgeUnconfirmed))
        );
        // Current judgements are left alone.
        let current = judgements.clone();
        upgrade_judgements("s-1", &findings, &run, &mut judgements);
        assert_eq!(judgements, current);
    }

    fn parse_err(v: serde_json::Value) -> String {
        match parse_atoms(&v, 4) {
            Ok(atoms) => panic!("accepted {atoms:?}"),
            Err(e) => e,
        }
    }

    #[test]
    fn valid_atoms_of_every_kind_are_read() {
        let n = serde_json::json!({"scan_id": "s-1", "node": 4});
        let all = serde_json::json!([
            {"atom": "flows", "source": n, "sink": n, "class": "sql-injection", "witness": "w-2"},
            {"atom": "source_controlled", "source": n, "spec_atom": "py.src"},
            {"atom": "reaches_position", "sink": n, "position": "query-text"},
            {"atom": "no_class_sanitizer", "witness": "w-2", "class": "sql-injection"},
            {"atom": "unguarded", "witness": "w-2", "guard_kinds": ["comparison"]},
            {"atom": "path_feasible", "witness": "w-2", "condition": ""},
            {"atom": "policy_violation", "route": n, "policy_atom": "p"},
            {"atom": "neutralizer_at", "node": n, "mechanism": "escape"},
            {"atom": "decline", "reason": "out-of-scope"},
            {"atom": "judgement_note", "code": "reachable"},
        ]);
        let atoms = parse_atoms(&all, 10).unwrap_or_default();
        assert_eq!(atoms.len(), 10);
        assert_eq!(
            atoms[0],
            ClaimAtom::Flows {
                source: r(4),
                sink: r(4),
                class: VulnClass::SqlInjection,
                witness: "w-2".into(),
            }
        );
    }

    #[test]
    fn anything_that_is_not_a_claim_atom_is_refused_with_its_place() {
        let n = serde_json::json!({"scan_id": "s-1", "node": 4});
        assert_eq!(
            parse_err(serde_json::json!({"atom": "decline"})),
            "atoms must be a list of claim atoms"
        );
        assert_eq!(parse_err(serde_json::json!([])), "atoms is empty");
        let five = serde_json::Value::Array(vec![
            serde_json::json!({"atom": "decline", "reason": "other"});
            5
        ]);
        assert_eq!(parse_err(five), "at most 4 atoms in one submission");
        assert!(
            parse_err(serde_json::json!([{"atom": "verdict", "value": "vulnerable"}]))
                .starts_with("atoms[0]: \"verdict\" is not a claim atom kind; the kinds are flows")
        );
        assert_eq!(
            parse_err(serde_json::json!([
                {"atom": "decline", "reason": "other"},
                {"atom": "decline", "reason": "other", "tier": "validated"}
            ])),
            "atoms[1]: unknown field \"tier\" for a decline atom"
        );
        assert_eq!(
            parse_err(
                serde_json::json!([{"atom": "flows", "source": n, "sink": n, "class": "sql-injection"}])
            ),
            "atoms[0]: a flows atom needs \"witness\""
        );
        assert_eq!(
            parse_err(serde_json::json!([{"reason": "other"}])),
            "atoms[0]: a claim atom needs an \"atom\" field naming its kind"
        );
        assert_eq!(
            parse_err(serde_json::json!([{"atom": "judgement_note", "code": "x".repeat(65)}])),
            "atoms[0]: code is longer than 64 characters"
        );
        assert_eq!(
            parse_err(
                serde_json::json!([{"atom": "no_class_sanitizer", "witness": "w-2", "class": "sqli"}])
            ),
            "atoms[0]: class: \"sqli\" is not a vulnerability class"
        );
        assert_eq!(
            parse_err(
                serde_json::json!([{"atom": "reaches_position", "sink": {"scan_id": "../../etc", "node": 1}, "position": "any"}])
            ),
            "atoms[0]: sink.scan_id is not a valid scan id"
        );
        assert_eq!(
            parse_err(
                serde_json::json!([{"atom": "reaches_position", "sink": {"scan_id": "s-1", "node": 4_294_967_296_u64}, "position": "any"}])
            ),
            "atoms[0]: sink.node must be an integer from 0 to 4294967295"
        );
        assert_eq!(
            parse_err(
                serde_json::json!([{"atom": "reaches_position", "sink": {"scan_id": "s-1", "node": 1.5}, "position": "any"}])
            ),
            "atoms[0]: sink.node must be an integer from 0 to 4294967295"
        );
        assert_eq!(
            parse_err(
                serde_json::json!([{"atom": "reaches_position", "sink": {"scan_id": "s-1", "node": 1, "extra": 0}, "position": "any"}])
            ),
            "atoms[0]: sink: unknown field \"extra\""
        );
        assert_eq!(
            parse_err(
                serde_json::json!([{"atom": "unguarded", "witness": "w-2", "guard_kinds": vec!["k"; 17]}])
            ),
            "atoms[0]: guard_kinds holds more than 16 kinds"
        );
        // Control characters in a refused kind are escaped in the message.
        let hostile = parse_err(serde_json::json!([{"atom": "\u{1b}[2J"}]));
        assert!(!hostile.contains('\u{1b}'), "{hostile}");
    }
}
