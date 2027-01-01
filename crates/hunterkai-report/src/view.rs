//! What every renderer starts from: the findings in report order with the word lock applied
//! (and, in a diff scan, only the findings it selected), counts by tier, the selection of what
//! is listed in full, and the coverage summary.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use hunterkai_core::ledger::{CoverageLedger, FileStatus, SkipRule};
use hunterkai_core::record::{Finding, Location};
use hunterkai_core::{BlockingCause, Disposition, Severity, Tier, VulnClass};

use crate::diff::{DiffScope, SelectedFinding};
use crate::failures;
use crate::fix_notes;
use crate::no_findings;
use crate::numbers::{Count, LineNo};
use crate::{DEFAULT_MAX_RESULTS, RenderNote, ReportError, ReportInput, ReportOptions, ScanMeta};

/// Every tier, in rank order (stronger evidence first).
pub(crate) const ALL_TIERS: [Tier; 10] = [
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
];

/// Section order for the terminal and Markdown: misuse first, then Validated, then candidates,
/// then the review tiers.
pub(crate) const SECTION_ORDER: [Tier; 9] = [
    Tier::MisusePresent,
    Tier::Validated,
    Tier::ValidatedPolicy,
    Tier::Candidate,
    Tier::AgentObserved,
    Tier::Plausible,
    Tier::Assist,
    Tier::Unresolved,
    Tier::Suppressed,
];

/// Tiers whose findings HunterKai stands behind as findings (SARIF `kind: fail`). Every other
/// tier is a review tier (`kind: review`).
pub(crate) fn is_verdict_tier(tier: Tier) -> bool {
    match tier {
        Tier::Validated | Tier::ValidatedPolicy | Tier::MisusePresent => true,
        Tier::Confirmed
        | Tier::Candidate
        | Tier::AgentObserved
        | Tier::Plausible
        | Tier::Assist
        | Tier::Unresolved
        | Tier::Suppressed => false,
    }
}

/// The word lock: true for tiers a report of this version may print.
pub(crate) fn printable(tier: Tier) -> bool {
    tier.renderable()
}

/// The stable serialized id of a tier (`candidate`, `misuse-present`, ...).
pub(crate) fn tier_id(tier: Tier) -> &'static str {
    match tier {
        Tier::Confirmed => "withheld",
        Tier::Validated => "validated",
        Tier::ValidatedPolicy => "validated-policy",
        Tier::MisusePresent => "misuse-present",
        Tier::Candidate => "candidate",
        Tier::AgentObserved => "agent-observed",
        Tier::Plausible => "plausible",
        Tier::Assist => "assist",
        Tier::Unresolved => "unresolved",
        Tier::Suppressed => "suppressed",
    }
}

/// The label users see. Never called for a locked tier.
pub(crate) fn tier_label(tier: Tier) -> &'static str {
    if printable(tier) {
        tier.label()
    } else {
        "withheld"
    }
}

/// The label users see for one finding: its tier's label, except that a candidate a model judged
/// and the engine did not raise reads "candidate, judged, not raised" ([`Tier::label_with`]).
pub(crate) fn finding_tier_label(f: &Finding) -> &'static str {
    if printable(f.tier) {
        f.tier.label_with(f.blocking_cause)
    } else {
        tier_label(f.tier)
    }
}

/// True for a candidate a model judged without confirming it.
pub(crate) fn judged_candidate(f: &Finding) -> bool {
    f.tier == Tier::Candidate && f.blocking_cause == Some(BlockingCause::JudgeUnconfirmed)
}

/// A heading for a tier's section.
pub(crate) fn section_title(tier: Tier) -> &'static str {
    match tier {
        Tier::MisusePresent => "Misuse present",
        Tier::Validated => "Validated",
        Tier::ValidatedPolicy => "Validated · policy",
        Tier::Candidate => "Candidates, not yet judged",
        Tier::AgentObserved => "Agent-observed",
        Tier::Plausible => "Plausible",
        Tier::Assist => "Assist pointers",
        Tier::Unresolved => "Unresolved",
        Tier::Suppressed => "Suppressed with certificate",
        Tier::Confirmed => "Withheld",
    }
}

/// A count of findings of one tier, as prose ("3 candidates, not yet judged").
pub(crate) fn tier_count_phrase(tier: Tier, n: Count) -> String {
    match tier {
        Tier::MisusePresent => format!("{n} misuse {}", n.plural("finding", "findings")),
        Tier::Validated => format!("{n} Validated"),
        Tier::ValidatedPolicy => format!("{n} Validated · policy"),
        Tier::Candidate => format!(
            "{n} {}, not yet judged",
            n.plural("candidate", "candidates")
        ),
        Tier::AgentObserved => format!("{n} agent-observed"),
        Tier::Plausible => format!("{n} Plausible"),
        Tier::Assist => format!("{n} Assist {}", n.plural("pointer", "pointers")),
        Tier::Unresolved => format!("{n} Unresolved"),
        Tier::Suppressed => format!("{n} suppressed with certificate"),
        Tier::Confirmed => format!("{n} withheld"),
    }
}

/// The objection of `input` for a finding, certified or disputed, if a judge made one.
pub(crate) fn objection_of<'a>(
    objections: &'a [crate::Objection],
    f: &Finding,
) -> Option<&'a crate::Objection> {
    objections.iter().find(|o| o.finding == f.id)
}

/// What an objection says, with the cited place already rendered (`place`) and `clean` applied
/// to every other repository, model or engine string: a dispute says the model disputed the
/// finding at the place and why the engine could not certify the objection, so the finding stays
/// listed; a certified objection says what the engine certified at the place.
pub(crate) fn objection_sentence(
    o: &crate::Objection,
    place: Option<String>,
    clean: impl Fn(&str) -> String,
) -> String {
    let mechanism = clean(&o.mechanism);
    let reason = clean(&o.reason);
    let at = match (place, o.what.as_deref()) {
        (Some(place), _) => format!("{place} (node {}, {})", o.node, o.role),
        (None, Some(what)) => format!(
            "the {} on the evidence path ({}, node {})",
            o.role,
            clean(what),
            o.node
        ),
        (None, None) => format!("node {} ({}) of the evidence path", o.node, o.role),
    };
    if o.certified {
        format!(
            "A model objected to this finding, and the engine certified the {mechanism} at {at} \
             ({reason})."
        )
    } else {
        format!(
            "A model disputed this finding ({mechanism}) at {at}; the engine could not certify \
             the objection ({reason}), so it stays listed."
        )
    }
}

/// The `dispute` of a finding in JSON and SARIF (`hk.dispute`): the mechanism the model named,
/// where the cited node is when the engine located it, the engine's reason, and whether the
/// engine certified the objection. Written only for a finding a judge objected to, so output
/// without judgements is unchanged.
pub(crate) fn dispute_value(o: &crate::Objection) -> serde_json::Value {
    let mut v = serde_json::json!({
        "mechanism": o.mechanism,
        "reason": o.reason,
        "certified": o.certified,
    });
    if let Some(loc) = &o.location {
        v["location"] = serde_json::json!({ "path": loc.path, "line": loc.span.start_line });
    }
    v
}

/// The condition a finding waits on, when that is its first blocking cause: which condition of
/// the sink or of the value, or which check of the code, HunterKai could not decide.
pub(crate) fn undecided_condition(f: &Finding) -> Option<&str> {
    if f.blocking_cause != Some(BlockingCause::UndecidedCondition) {
        return None;
    }
    f.witness.last()?.undecided_condition()
}

/// The checks of the address that the code makes before a request, which hold no finding, and that
/// HunterKai does not judge them.
pub(crate) fn address_checks(f: &Finding) -> Option<&str> {
    f.witness.last()?.address_checks()
}

/// Why a finding sits in its tier: the first blocking cause when there is one, otherwise what
/// the tier means.
pub(crate) fn tier_reason(f: &Finding, meta: &ScanMeta) -> &'static str {
    if let Some(reason) = crate::blocking_reason(f, &meta.held_through_functions) {
        return reason;
    }
    match f.tier {
        Tier::Validated => "a model's claims are consistent with the engine's evidence",
        Tier::ValidatedPolicy => "a route violates a policy you accepted",
        Tier::MisusePresent => "a local engine rule matched; this is not a claim of exploitability",
        Tier::Candidate => "an engine-only flow that no model has judged",
        Tier::AgentObserved => "your agent host judged a slice and the engine re-derived it",
        Tier::Plausible => "a witness exists but something blocks a stronger tier",
        Tier::Assist => "a review pointer, not a vulnerability claim",
        Tier::Unresolved => "a judgement could not be completed",
        Tier::Suppressed => "suppressed with an engine certificate",
        Tier::Confirmed => "withheld",
    }
}

pub(crate) fn severity_id(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

/// What a finding's disposition says when the finding is not open, printed under its tier:
/// dismissed, baselined or refuted findings stay listed, never silently dropped.
pub(crate) fn disposition_note(f: &Finding) -> Option<&'static str> {
    match f.disposition {
        Disposition::Open => None,
        Disposition::HumanDismissed => Some(
            "dismissed by a person (a dismissal or ignore marker this trusted repository holds); not open",
        ),
        Disposition::Baselined => {
            Some("accepted in the baseline of this trusted repository; not open")
        }
        Disposition::RefutedWithEngineCertificate => {
            Some("refuted with an engine certificate; not open")
        }
    }
}

/// The fix of a finding in one line: the title of its fix note, or the note's id (record text,
/// passed through `clean`) when the engine ships no such note.
pub(crate) fn fix_line(f: &Finding, clean: impl Fn(&str) -> String) -> String {
    match fix_notes::find(&f.fix_note) {
        Some(note) => note.title().to_string(),
        None => clean(&f.fix_note),
    }
}

/// True when a finding is about a secret: its snippets are never printed, only the masked value.
pub(crate) fn is_secret_finding(f: &Finding) -> bool {
    f.secret.is_some() || f.class == VulnClass::HardcodedSecret
}

/// The text printed instead of a snippet of a secret finding.
pub(crate) const SECRET_SNIPPET: &str = "[snippet withheld: it holds a secret]";

/// The masked form of a secret: escaped prefix, length and the first 8 hex digits of its hash.
/// Built here rather than with `MaskedSecret::display`, so that a malformed record cannot make
/// it panic and so the length prints through [`Count`].
pub(crate) fn masked_secret(f: &Finding, escape: impl Fn(&str) -> String) -> Option<String> {
    let m = f.secret.as_ref()?;
    let hash: String = m
        .hash
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(8)
        .collect();
    let prefix: String = m.prefix.chars().take(4).collect();
    let n = Count(u64::from(m.length));
    Some(format!(
        "{}…({n} {}, #{hash})",
        escape(&prefix),
        n.plural("char", "chars")
    ))
}

/// The snippet a renderer may print for a location of a finding: never the snippet of a secret
/// finding.
pub(crate) fn printable_snippet<'f>(f: &Finding, loc: &'f Location) -> Option<&'f str> {
    if is_secret_finding(f) {
        return None;
    }
    loc.snippet.as_deref().filter(|s| !s.is_empty())
}

/// `path:line` for display, with the path already escaped by the caller's format.
pub(crate) fn place(path_escaped: &str, loc: &Location) -> String {
    if loc.span.start_line > 0 {
        format!("{path_escaped}:{}", LineNo(loc.span.start_line))
    } else {
        path_escaped.to_string()
    }
}

/// Sort key: tier rank, weakest edge (none first, then strict to unknown), severity, path,
/// position, rule, occurrence id, display id. Total and stable, so output is deterministic.
pub(crate) fn order(a: &Finding, b: &Finding) -> std::cmp::Ordering {
    let edge = |f: &Finding| f.edge_tier.map_or(0u8, |e| 1 + e as u8);
    a.tier
        .rank()
        .cmp(&b.tier.rank())
        .then_with(|| edge(a).cmp(&edge(b)))
        .then_with(|| a.severity.cmp(&b.severity))
        .then_with(|| a.location.path.cmp(&b.location.path))
        .then_with(|| a.location.span.start_line.cmp(&b.location.span.start_line))
        .then_with(|| a.location.span.start_col.cmp(&b.location.span.start_col))
        .then_with(|| a.rule_id.cmp(&b.rule_id))
        .then_with(|| a.occurrence_id.cmp(&b.occurrence_id))
        .then_with(|| a.id.cmp(&b.id))
}

/// The coverage numbers every report prints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CoverageSummary {
    pub universe: u64,
    /// Analysed fully or partly.
    pub analysed: u64,
    pub partial: u64,
    pub crashed: u64,
    pub capped: u64,
    /// Skipped files plus files inside skipped directories.
    pub skipped: u64,
    pub not_analysed: u64,
    /// Skip counts by rule, largest first.
    pub rules: Vec<(SkipRule, u64)>,
    pub unresolved_calls: u64,
    /// The sentence naming the web frameworks in use that have no model ([`crate::unmodelled`]).
    pub unmodelled: Option<String>,
    /// Layer name and state, in ledger order.
    pub layers: Vec<(String, String)>,
}

impl CoverageSummary {
    pub(crate) fn of(ledger: &CoverageLedger) -> CoverageSummary {
        let t = &ledger.totals;
        let mut by_rule: BTreeMap<SkipRule, u64> = BTreeMap::new();
        let mut add = |rule: SkipRule, n: u64| {
            let e = by_rule.entry(rule).or_default();
            *e = e.saturating_add(n);
        };
        for f in &ledger.files {
            if let FileStatus::Skipped { rule } = f.status {
                add(rule, 1);
            }
        }
        for d in &ledger.skipped_dirs {
            add(d.rule, d.files);
        }
        let mut rules: Vec<(SkipRule, u64)> = by_rule.into_iter().filter(|(_, n)| *n > 0).collect();
        rules.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        CoverageSummary {
            universe: t.universe,
            analysed: t.analysed.saturating_add(t.partial),
            partial: t.partial,
            crashed: t.crashed,
            capped: t.capped,
            skipped: t.skipped.saturating_add(t.skipped_dir_files),
            not_analysed: t.not_analysed,
            rules,
            unresolved_calls: ledger.call_sites.unknown,
            unmodelled: crate::unmodelled::statement(ledger),
            layers: ledger
                .layers
                .iter()
                .map(|l| (l.name.clone(), l.state.clone()))
                .collect(),
        }
    }

    /// The top skip rules as `label (n), ...`, at most `k` of them. Engine text only.
    fn top_rules(&self, k: usize) -> String {
        let mut s = String::new();
        for (i, (rule, n)) in self.rules.iter().take(k).enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            let _ = write!(s, "{} ({})", rule.label(), Count(*n));
        }
        s
    }

    /// The one-line coverage statement, for example
    /// `analysed 120 of 140 files (3 partially); 16 skipped: top rules minified (10), ...`.
    /// Engine text only: it holds no repository text.
    pub(crate) fn line(&self) -> String {
        let mut s = format!(
            "analysed {} of {} {}",
            Count(self.analysed),
            Count(self.universe),
            Count(self.universe).plural("file", "files")
        );
        if self.partial > 0 {
            let _ = write!(s, " ({} partially)", Count(self.partial));
        }
        if self.crashed > 0 {
            let _ = write!(s, "; {} crashed", Count(self.crashed));
        }
        if self.capped > 0 {
            let _ = write!(s, "; {} capped by a work bound", Count(self.capped));
        }
        let _ = write!(s, "; {} skipped", Count(self.skipped));
        if self.skipped > 0 {
            let _ = write!(s, ": top rules {}", self.top_rules(3));
        }
        if self.not_analysed > 0 {
            let _ = write!(s, "; {} present but not analysed", Count(self.not_analysed));
        }
        s
    }

    /// The message of a scan without findings in the machine formats, with every layer and the
    /// versions. It always ends with "This does not mean the code is secure." The terminal and
    /// Markdown print [`View::nothing_listed`].
    pub(crate) fn zero_message(&self, engine: &str, spec: &str, configuration: &str) -> String {
        let mut s = format!(
            "No findings in the analysed set: {} {} analysed, {} partially, {} skipped",
            Count(self.analysed),
            Count(self.analysed).plural("file", "files"),
            Count(self.partial),
            Count(self.skipped)
        );
        if self.skipped > 0 {
            let _ = write!(s, " (top rules: {})", self.top_rules(3));
        }
        if self.crashed > 0 {
            let _ = write!(s, ", {} crashed", Count(self.crashed));
        }
        if self.capped > 0 {
            let _ = write!(s, ", {} capped", Count(self.capped));
        }
        if self.not_analysed > 0 {
            let _ = write!(s, ", {} present but not analysed", Count(self.not_analysed));
        }
        let _ = write!(
            s,
            "; {} call {} unresolved",
            Count(self.unresolved_calls),
            Count(self.unresolved_calls).plural("site", "sites")
        );
        if !self.layers.is_empty() {
            s.push_str("; layers: ");
            for (i, (name, state)) in self.layers.iter().enumerate() {
                if i > 0 {
                    s.push_str(", ");
                }
                let _ = write!(s, "{name} {state}");
            }
        }
        let _ = write!(
            s,
            "; engine {engine}, spec pack {spec}, configuration {configuration}. \
             This does not mean the code is secure."
        );
        s
    }
}

/// Candidates of one rule named under an entry before the rest is counted.
const NAMED_CANDIDATES: usize = 3;

/// What the candidates of one entry have in common.
#[derive(PartialEq, Eq, Hash)]
struct SourceKey<'a> {
    path: &'a str,
    line: u32,
    disposition: Disposition,
    cause: Option<BlockingCause>,
    /// In a diff scan, why it was selected.
    selection: Option<(bool, bool, bool, bool)>,
}

/// One entry of a listing: a finding in full and, for a candidate, the others that start at the
/// same source line.
pub(crate) struct Entry<'a> {
    pub finding: &'a Finding,
    /// By rule, in the order of each rule's first candidate.
    pub others: Vec<SameSource<'a>>,
}

/// The other candidates of an entry that one rule found.
pub(crate) struct SameSource<'a> {
    pub rule: &'a str,
    pub class: VulnClass,
    /// The ones named by id and place.
    pub named: Vec<&'a Finding>,
    /// How many there are in all.
    pub total: u64,
}

impl SameSource<'_> {
    /// The ones that are only counted.
    pub(crate) fn unnamed(&self) -> Count {
        Count(self.total.saturating_sub(Count::of_len(self.named.len()).0))
    }
}

impl<'a> Entry<'a> {
    fn add(&mut self, f: &'a Finding) {
        match self.others.iter_mut().find(|s| s.rule == f.rule_id) {
            Some(same) => {
                same.named.push(f);
                same.total += 1;
            }
            None => self.others.push(SameSource {
                rule: &f.rule_id,
                class: f.class,
                named: vec![f],
                total: 1,
            }),
        }
    }

    /// The findings the entry names: its own and the others by id and place.
    pub(crate) fn named(&self) -> usize {
        1 + self.others.iter().map(|s| s.named.len()).sum::<usize>()
    }
}

/// The listing of one tier.
pub(crate) struct Section<'a> {
    pub tier: Tier,
    pub entries: Vec<Entry<'a>>,
    /// Findings of the tier.
    pub total: u64,
    /// The same findings by rule.
    by_rule: BTreeMap<&'a str, u64>,
}

impl<'a> Section<'a> {
    /// The findings the section does not name, by rule.
    fn rest(&self) -> BTreeMap<&'a str, u64> {
        let mut rest = self.by_rule.clone();
        let mut name = |rule: &str, n: usize| {
            if let Some(left) = rest.get_mut(rule) {
                *left = left.saturating_sub(Count::of_len(n).0);
            }
        };
        for entry in &self.entries {
            name(&entry.finding.rule_id, 1);
            for same in &entry.others {
                name(same.rule, same.named.len());
            }
        }
        rest.retain(|_, n| *n > 0);
        rest
    }

    /// The section with its first `n` entries: the findings of the others are only counted.
    pub(crate) fn keep(&mut self, n: usize) {
        self.entries.truncate(n);
    }

    /// The section when it only counts its findings.
    pub(crate) fn only_counted(&self) -> Section<'a> {
        Section {
            tier: self.tier,
            entries: Vec::new(),
            total: self.total,
            by_rule: self.by_rule.clone(),
        }
    }

    /// The findings the section names, in full or by id and place.
    pub(crate) fn named(&self) -> u64 {
        self.entries
            .iter()
            .map(|e| Count::of_len(e.named()).0)
            .sum()
    }

    /// The numbers of the section's heading: `3`, or `42, listing 9`.
    pub(crate) fn numbers(&self) -> String {
        let (total, named) = (Count(self.total), Count(self.named()));
        if named == total {
            total.to_string()
        } else {
            format!("{total}, listing {named}")
        }
    }

    /// The exact count of the findings the section does not name, by rule, followed by `hint`
    /// ([`Listing::hint`]); `None` when it names them all. `clean` escapes a rule id.
    pub(crate) fn rest_line(&self, hint: &str, clean: impl Fn(&str) -> String) -> Option<String> {
        let rest = self.rest();
        let total: u64 = rest.values().sum();
        if total == 0 {
            return None;
        }
        let by_rule: Vec<String> = rest
            .iter()
            .map(|(rule, n)| format!("{} {}", Count(*n), clean(rule)))
            .collect();
        Some(format!(
            "{} more not listed: {}.{hint}",
            Count(total),
            by_rule.join(", ")
        ))
    }
}

/// What the terminal and Markdown list ([`View::listing`]).
pub(crate) struct Listing<'a> {
    /// The shown tiers that have findings, in section order.
    pub sections: Vec<Section<'a>>,
    pub notes: Vec<RenderNote>,
    /// The option that lists what the report leaves out, as a sentence that starts with a space.
    /// Empty when the option would not help: the listing reached [`ReportOptions::max_results`],
    /// or the caller set that limit itself. A note then says where every finding is.
    pub hint: String,
}

/// The prepared input of one render.
pub(crate) struct View<'a> {
    pub input: &'a ReportInput<'a>,
    /// Printable findings in report order.
    pub findings: Vec<&'a Finding>,
    /// Count of printable findings by tier.
    pub by_tier: BTreeMap<Tier, u64>,
    /// Candidates among them a model judged without confirming them ([`judged_candidate`]).
    pub judged_candidates: u64,
    /// Findings withheld by the word lock.
    pub withheld: u64,
    /// In a diff scan, printable findings of the tree the scan did not select.
    pub outside: u64,
    pub coverage: CoverageSummary,
}

impl<'a> View<'a> {
    pub(crate) fn new(input: &'a ReportInput<'a>) -> Result<View<'a>, ReportError> {
        input.ledger.check_conservation()?;
        let mut findings: Vec<&Finding> = Vec::with_capacity(input.findings.len());
        let mut withheld = 0u64;
        let mut outside = 0u64;
        let diff = input.meta.diff.as_ref();
        for f in input.findings {
            if input.without_tests && !f.scope.is_production() {
                continue;
            }
            if diff.is_some_and(|d| d.selection(&f.occurrence_id).is_none()) {
                if printable(f.tier) {
                    outside += 1;
                }
                continue;
            }
            if printable(f.tier) {
                findings.push(f);
            } else {
                withheld += 1;
            }
        }
        findings.sort_by(|a, b| order(a, b));
        let mut by_tier: BTreeMap<Tier, u64> = BTreeMap::new();
        let mut judged_candidates = 0u64;
        for f in &findings {
            *by_tier.entry(f.tier).or_default() += 1;
            if judged_candidate(f) {
                judged_candidates += 1;
            }
        }
        Ok(View {
            input,
            findings,
            by_tier,
            judged_candidates,
            withheld,
            outside,
            coverage: CoverageSummary::of(input.ledger),
        })
    }

    /// The diff scope of a diff scan.
    pub(crate) fn diff(&self) -> Option<&'a DiffScope> {
        self.input.meta.diff.as_ref()
    }

    /// Why a diff scan selected `f`.
    pub(crate) fn selection(&self, f: &Finding) -> Option<&'a SelectedFinding> {
        self.diff().and_then(|d| d.selection(&f.occurrence_id))
    }

    /// The message of a diff scan that selected none of the tree's findings. It always ends
    /// with "This does not mean the code is secure."
    pub(crate) fn outside_message(&self) -> String {
        let n = Count(self.outside);
        format!(
            "No finding to list: {} of the tree lie{} outside the change (a full scan lists \
             {}). This does not mean the code is secure.",
            if n.0 == 1 {
                "the 1 finding".to_string()
            } else {
                format!("all {n} findings")
            },
            if n.0 == 1 { "s" } else { "" },
            n.plural("it", "them")
        )
    }

    /// What the terminal and Markdown say when no finding is selected, in plain words
    /// ([`crate::no_findings`]). `root` is the escaped name of the scanned folder and `clean`
    /// escapes a path for the output format. What failed is said first ([`crate::failures`]).
    pub(crate) fn nothing_listed(&self, root: &str, clean: impl Fn(&str) -> String) -> String {
        let message = if let Some(message) = self
            .diff()
            .and_then(|d| no_findings::change_without_source(d, self.input.ledger, self.outside))
        {
            message
        } else if self.outside > 0 {
            self.outside_message()
        } else {
            no_findings::message(self.input.ledger, root, clean)
        };
        failures::before(message, self.input.ledger)
    }

    /// One sentence for each stage of the scan that failed ([`failures::statements`]).
    pub(crate) fn failures(&self) -> Vec<&'static str> {
        failures::statements(self.input.ledger)
    }

    pub(crate) fn options(&self) -> &ReportOptions {
        &self.input.options
    }

    pub(crate) fn count(&self, tier: Tier) -> u64 {
        self.by_tier.get(&tier).copied().unwrap_or(0)
    }

    /// The candidates as (not yet judged, judged and not raised).
    fn candidate_split(&self) -> (Count, Count) {
        let judged = self.judged_candidates;
        (
            Count(self.count(Tier::Candidate).saturating_sub(judged)),
            Count(judged),
        )
    }

    /// The heading of a tier's section. Candidates are "not yet judged" only while no model has
    /// judged any of them; a section that holds judged ones says how many of each it holds.
    pub(crate) fn section_heading(&self, tier: Tier) -> String {
        if tier != Tier::Candidate || self.judged_candidates == 0 {
            return section_title(tier).to_string();
        }
        match self.candidate_split() {
            (Count(0), _) => "Candidates, judged, not raised".to_string(),
            (open, judged) => {
                format!("Candidates: {open} not yet judged, {judged} judged, not raised")
            }
        }
    }

    /// The findings of one tier counted as prose, with the candidates split as in
    /// [`View::section_heading`].
    pub(crate) fn count_phrase(&self, tier: Tier) -> String {
        let n = Count(self.count(tier));
        if tier != Tier::Candidate || self.judged_candidates == 0 {
            return tier_count_phrase(tier, n);
        }
        match self.candidate_split() {
            (Count(0), _) => format!(
                "{n} {}, judged, not raised",
                n.plural("candidate", "candidates")
            ),
            (open, judged) => format!(
                "{n} {} ({open} not yet judged, {judged} judged, not raised)",
                n.plural("candidate", "candidates")
            ),
        }
    }

    pub(crate) fn of_tier(&self, tier: Tier) -> impl Iterator<Item = &'a Finding> + '_ {
        self.findings
            .iter()
            .copied()
            .filter(move |f| f.tier == tier)
    }

    /// Tiers that have findings but are not listed in full, with their counts.
    pub(crate) fn not_listed(&self) -> Vec<(Tier, u64)> {
        SECTION_ORDER
            .iter()
            .filter(|t| !self.options().show.contains(t))
            .map(|t| (*t, self.count(*t)))
            .filter(|(_, n)| *n > 0)
            .collect()
    }

    /// The sentence naming the rules held for review ([`crate::held_rules`]) and, while Plausible
    /// is not shown, the option that lists their findings. That option is left out when it would
    /// not list them all. `None` when no finding is held back by its rule. Not escaped.
    pub(crate) fn held_rules_line(&self) -> Option<String> {
        let through_functions = &self.input.meta.held_through_functions;
        let findings = self.findings.iter().copied();
        let statement = crate::held_rules::statement(findings, through_functions)?;
        let opts = self.options();
        let all_fit = usize::try_from(self.count(Tier::Plausible))
            .is_ok_and(|plausible| plausible <= opts.max_results);
        Some(if all_fit && !opts.show.contains(&Tier::Plausible) {
            format!("{statement} --show plausible lists them.")
        } else {
            statement
        })
    }

    /// What the terminal and Markdown list, in section order: the entries of each shown tier,
    /// within the rule limit, the candidate limit and `max_results`, and what they leave out.
    pub(crate) fn listing(&self) -> Listing<'a> {
        let opts = self.options();
        // A caller that sets a limit asks for a short list of entries. The other candidates of an
        // entry then stay few and do not count against it, or one source line could use it up.
        let short_list = opts.max_results < DEFAULT_MAX_RESULTS;
        let few_names = short_list || opts.rule_limit.is_some();
        let mut budget = opts.max_results;
        let mut out: Vec<Section<'a>> = Vec::new();
        let mut capped = false;
        for tier in SECTION_ORDER {
            if !opts.show.contains(&tier) || self.count(tier) == 0 {
                continue;
            }
            let mut section = Section {
                tier,
                entries: Vec::new(),
                total: self.count(tier),
                by_rule: BTreeMap::new(),
            };
            for f in self.of_tier(tier) {
                *section.by_rule.entry(&f.rule_id).or_default() += 1;
            }
            let mut of_rule: BTreeMap<&str, usize> = BTreeMap::new();
            for mut entry in self.entries(tier) {
                let n = of_rule.entry(entry.finding.rule_id.as_str()).or_default();
                let over = opts.rule_limit.is_some_and(|limit| *n >= limit)
                    || (tier == Tier::Candidate
                        && opts
                            .candidate_limit
                            .is_some_and(|limit| section.entries.len() >= limit));
                if over || budget == 0 {
                    capped |= !over;
                    continue;
                }
                *n += 1;
                budget -= 1;
                for same in &mut entry.others {
                    if few_names {
                        same.named.truncate(NAMED_CANDIDATES);
                        continue;
                    }
                    if same.named.len() > budget {
                        same.named.truncate(budget);
                        capped = true;
                    }
                    budget -= same.named.len();
                }
                section.entries.push(entry);
            }
            out.push(section);
        }
        let hint = if capped || short_list {
            String::new()
        } else if self.findings.len() > opts.max_results {
            format!(
                " --show all lists the first {} findings.",
                Count::of_len(opts.max_results)
            )
        } else {
            " --show all lists every finding.".to_string()
        };
        let listed: u64 = out.iter().map(Section::named).sum();
        let total: u64 = out.iter().map(|s| s.total).sum();
        let mut notes = Vec::new();
        if listed < total {
            let (listed, total) = (Count(listed), Count(total));
            notes.push(if hint.is_empty() {
                RenderNote::ResultsCapped { listed, total }
            } else {
                RenderNote::ListingLimited { listed, total }
            });
        }
        if self.withheld > 0 {
            notes.push(RenderNote::WithheldLockedTier {
                count: Count(self.withheld),
            });
        }
        Listing {
            sections: out,
            notes,
            hint,
        }
    }

    /// The entries of a tier: the open ones, then the dismissed, baselined and refuted ones, each
    /// in report order. Candidates that start at the same source line are
    /// one entry, led by the first of them in report order: one value of the request often reaches
    /// many calls, and whoever reads one of them has read the start of all. A candidate stands
    /// alone when it has no source, when a judge objected to it, or when what is printed about its
    /// state (disposition, tier reason, why a diff scan selected it) differs.
    fn entries(&self, tier: Tier) -> Vec<Entry<'a>> {
        let mut entries: Vec<Entry<'a>> = Vec::new();
        let mut by_source: HashMap<SourceKey<'a>, usize> = HashMap::new();
        for f in self.of_tier(tier) {
            let key = self.source_key(f);
            let known = key.as_ref().and_then(|k| by_source.get(k)).copied();
            if let Some(entry) = known.and_then(|i| entries.get_mut(i)) {
                entry.add(f);
                continue;
            }
            if let Some(key) = key {
                by_source.insert(key, entries.len());
            }
            entries.push(Entry {
                finding: f,
                others: Vec::new(),
            });
        }
        // Accepted findings never take the place of an open one under a limit.
        entries.sort_by_key(|e| e.finding.disposition != Disposition::Open);
        entries
    }

    /// What the candidates of one entry share, or `None` for a finding that stands alone.
    fn source_key(&self, f: &'a Finding) -> Option<SourceKey<'a>> {
        let source = f.source.as_ref()?;
        let selection = self.selection(f);
        if f.tier != Tier::Candidate
            || source.path.is_empty()
            || source.span.start_line == 0
            || objection_of(self.input.objections, f).is_some()
            // The entry names the new places of one finding.
            || selection.is_some_and(|s| !s.new_places.is_empty())
        {
            return None;
        }
        Some(SourceKey {
            path: source.path.as_str(),
            line: source.span.start_line,
            disposition: f.disposition,
            cause: f.blocking_cause,
            selection: selection.map(|s| {
                (
                    s.touches_change,
                    s.new_since_base,
                    s.in_base,
                    s.plausible_in_base,
                )
            }),
        })
    }

    /// The first 12 characters of the spec hash, unescaped: callers escape it for their format.
    pub(crate) fn spec_short(&self) -> String {
        self.input.meta.spec_hash.chars().take(12).collect()
    }
}

/// The first finding a listing holds.
pub(crate) fn first_listed<'a>(sections: &[Section<'a>]) -> Option<&'a Finding> {
    sections
        .iter()
        .flat_map(|s| &s.entries)
        .map(|e| e.finding)
        .next()
}

/// The sentences of the notes a terminal or Markdown report prints at its end. What a listing
/// leaves out is said under its section ([`Section::rest_line`]), with the option that lists it.
pub(crate) fn printed_notes(notes: &[RenderNote]) -> Vec<String> {
    notes
        .iter()
        .filter(|n| !matches!(n, RenderNote::ListingLimited { .. }))
        .map(note_text)
        .collect()
}

/// The sentence for a [`RenderNote`]. Engine text only; it never names the locked tier.
pub(crate) fn note_text(note: &RenderNote) -> String {
    match note {
        RenderNote::WithheldLockedTier { count } => format!(
            "{count} {} withheld: {} tier cannot be printed by this version.",
            count.plural("finding", "findings"),
            count.plural("its", "their")
        ),
        RenderNote::ListingLimited { listed, total } => {
            format!("Listing {listed} of {total} findings.")
        }
        RenderNote::ResultsCapped { listed, total } => format!(
            "Listing capped at {listed} of {total} findings; {}.",
            every_record(*total)
        ),
        RenderNote::SizeLimited { listed, total } => format!(
            "Listing {listed} of {total} findings to keep this report within its size limit; {}.",
            every_record(*total)
        ),
    }
}

/// Where every record of `total` findings is. The JSON report has a cap of its own.
fn every_record(total: Count) -> &'static str {
    if total > Count::of_len(DEFAULT_MAX_RESULTS) {
        "the run state holds every record"
    } else {
        "the JSON report and the run state hold every record"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_tiers_are_listed_once_in_rank_order() {
        for (i, t) in ALL_TIERS.iter().enumerate() {
            assert_eq!(usize::from(t.rank()), i);
        }
        for t in ALL_TIERS {
            assert_eq!(SECTION_ORDER.contains(&t), printable(t));
        }
    }

    #[test]
    fn tier_ids_match_serde() {
        for t in ALL_TIERS.into_iter().filter(|t| printable(*t)) {
            let json = serde_json::to_string(&t).unwrap();
            assert_eq!(json, format!("\"{}\"", tier_id(t)));
        }
    }

    #[test]
    fn the_locked_tier_has_no_printable_word() {
        let t = Tier::Confirmed;
        for s in [
            tier_id(t),
            tier_label(t),
            section_title(t),
            &tier_count_phrase(t, Count(2)),
        ] {
            assert!(!s.to_ascii_lowercase().contains("confirm"), "{s}");
        }
    }
}
