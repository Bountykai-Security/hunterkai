//! Rules held for review, from their declaration to every report: a flow rule and a misuse rule
//! with the mark `held_for_review`, and an unmarked twin of each. The rules, the library they are
//! about and the scanned file are made up, so what they show does not depend on which shipped rule
//! is held. One test scans the repository's fixtures for the marks the shipped rules carry.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use common::{Client, State, Tree, stored};
use hunterkai_core::config::ScanConfig;
use hunterkai_core::ledger::CoverageLedger;
use hunterkai_core::record::{Finding, FindingScope};
use hunterkai_core::{BlockingCause, Disposition, FileKind, Tier};
use hunterkai_engine::explain::{ExplainOptions, explain};
use hunterkai_engine::program_facts::ProgramFacts;
use hunterkai_engine::records::{self, FileTexts};
use hunterkai_engine::reports::{self, ReportFormat, ReportRequest};
use hunterkai_engine::scan::ScanSummary;
use hunterkai_engine::tiering::HeldRules;
use hunterkai_engine::trust::InTree;
use hunterkai_flow::FlowOptions;
use hunterkai_ledger::in_tree::{write_baseline, write_dismissal};
use hunterkai_ledger::{Baseline, BaselineEntry, Dismissal, ScanId, ScanRecord};
use hunterkai_misuse::{CheckOptions, FileInput, RulePack};
use hunterkai_report::{DiffScope, ScanMeta, gate};
use hunterkai_specs::flow_rules::HeldForReview;
use hunterkai_specs::{SpecSet, parse_pack};
use serde_json::{Value, json};

/// A library that reads a meter and drives sprinklers. `{mark}` is the place of the mark.
const SPECS: &str = r#"
pack: python/sprinklers
family: python
version: 1
sources:
  - id: py.sprinklers.reading
    path: sprinklers.reading()
    tests: {must_flow: x, must_not_flow: y}
sinks:
  - id: py.sprinklers.call-station
    path: sprinklers.call_station
    class: ssrf
    fix_note: ssrf-allowlist
    tests: {must_flow: x, must_not_flow: y}
  - id: py.sprinklers.run-script
    path: sprinklers.run_script
    class: command-injection
    fix_note: command-no-shell
    tests: {must_flow: x, must_not_flow: y}
{mark}
"#;

/// Two misuse rules of that library.
const RULES: &str = r#"
version: 1
family: python
rules:
  - id: py.valve-left-open
    class: misconfiguration
    title: Valve left open
    message: The valve is opened and nothing closes it.
    fix_note: demo-note
{mark}
    query: |
      (call function: (attribute attribute: (identifier) @name (#eq? @name "open_valve"))) @report
    tests:
      must_match: sprinklers.open_valve()
      must_not_match: sprinklers.close_valve()
  - id: py.valve-forced
    class: misconfiguration
    title: Valve forced
    message: The valve is forced.
    fix_note: demo-note
    query: |
      (call function: (attribute attribute: (identifier) @name (#eq? @name "force_valve"))) @report
    tests:
      must_match: sprinklers.force_valve()
      must_not_match: sprinklers.open_valve()
"#;

const PATH: &str = "garden/watering.py";

const CODE: &str = r#"import sprinklers


def water():
    amount = sprinklers.reading()
    sprinklers.call_station(amount)
    sprinklers.run_script(amount)
    sprinklers.open_valve()
    sprinklers.force_valve()
"#;

const HELD: [&str; 2] = ["py.ssrf", "py.valve-left-open"];

/// What reports and the scan summary say about the findings of [`HELD`]; the summary adds
/// [`SUMMARY_OPTION`].
const HELD_LINE: &str = "Held for review: 2 findings of rules that still raise more false alarms \
                         than real findings on ordinary code (1 py.ssrf, 1 py.valve-left-open).";

const SUMMARY_OPTION: &str = " `hunterkai scan --show plausible` lists them (in SARIF: \
                              --sarif-include plausible).";

/// The findings of [`CODE`], made as a scan makes them, with the first rule of each kind held
/// (`marked`) or none.
fn findings(marked: bool) -> Vec<Finding> {
    let mark = |line: &'static str| if marked { line } else { "" };
    let specs = SPECS.replace(
        "{mark}",
        mark("flow_rules:\n  - {id: py.ssrf, held_for_review: true}"),
    );
    let specs = SpecSet::new(vec![parse_pack("sprinklers.yaml", &specs).unwrap()]).unwrap();
    let rules = RULES.replace("{mark}", mark("    held_for_review: true"));
    let rules = RulePack::load(&[("sprinklers.yaml", &rules)]).unwrap();

    let tree = Tree::new();
    tree.write(PATH, CODE);
    let config = ScanConfig::default();
    let universe = hunterkai_universe::enumerate(tree.path(), &config).unwrap();
    let kind = FileKind::from_path(PATH);
    let units = hunterkai_parse::parse_file(kind, CODE.as_bytes(), config.max_depth).unwrap();
    let modules = [hunterkai_python::lower(&units[0], CODE.as_bytes(), PATH)];
    let (flow, _) = hunterkai_engine::inventory::analyse(
        &modules,
        &specs,
        &FlowOptions::default(),
        &Default::default(),
    )
    .expect("the analysis runs");
    let input = FileInput {
        path: PATH,
        kind,
        bytes: CODE.as_bytes(),
        units: &units,
    };
    let misuse = rules.check_file(&input, &CheckOptions::default());

    let secrets = BTreeMap::new();
    let texts = FileTexts::new(&universe, &secrets);
    let mut drafts = Vec::new();
    for (i, c) in flow.candidates.iter().enumerate() {
        let facts = ProgramFacts::default();
        drafts.push(records::flow_draft(i, c, false, &facts, &texts));
    }
    for m in &misuse.findings {
        drafts.push(records::misuse_draft(PATH, m, &[], None));
    }
    records::assign_occurrence_ids(&mut drafts);
    records::number(drafts, &HeldRules::of(&specs, &rules.rules())).0
}

fn by_rule(findings: &[Finding]) -> BTreeMap<&str, &Finding> {
    let map: BTreeMap<&str, &Finding> = findings.iter().map(|f| (f.rule_id.as_str(), f)).collect();
    assert_eq!(map.len(), findings.len(), "one finding of each rule");
    map
}

fn report(format: ReportFormat, findings: &[Finding], show: Option<&[Tier]>) -> String {
    let tiers = show.map(|t| t.iter().copied().collect::<BTreeSet<Tier>>());
    let request = ReportRequest {
        show: tiers.clone(),
        sarif_include: tiers,
        ..ReportRequest::default()
    };
    let ledger = CoverageLedger::default();
    reports::render(format, findings, &ledger, &ScanMeta::default(), &request)
        .unwrap()
        .output
}

#[test]
fn only_the_findings_of_a_marked_rule_are_lowered() {
    let tiers = |findings: &[Finding]| -> Vec<(String, Tier, Option<BlockingCause>)> {
        by_rule(findings)
            .into_iter()
            .map(|(rule, f)| (rule.to_string(), f.tier, f.blocking_cause))
            .collect()
    };
    let row = |rule: &str, tier, cause| (rule.to_string(), tier, cause);
    assert_eq!(
        tiers(&findings(false)),
        [
            row("py.command-injection", Tier::Candidate, None),
            row("py.ssrf", Tier::Candidate, None),
            row("py.valve-forced", Tier::MisusePresent, None),
            row("py.valve-left-open", Tier::MisusePresent, None),
        ]
    );
    let held = Some(BlockingCause::HeldRule);
    assert_eq!(
        tiers(&findings(true)),
        [
            row("py.command-injection", Tier::Candidate, None),
            row("py.ssrf", Tier::Plausible, held),
            row("py.valve-forced", Tier::MisusePresent, None),
            row("py.valve-left-open", Tier::Plausible, held),
        ]
    );
}

fn summary(findings: &[Finding], diff: Option<&DiffScope>) -> ScanSummary {
    let record = ScanRecord::new(&ScanId::new("held-rules").unwrap());
    let meta = ScanMeta {
        diff: diff.cloned(),
        ..ScanMeta::default()
    };
    ScanSummary::of(&record, findings, &CoverageLedger::default(), &meta)
}

#[test]
fn the_scan_summary_names_the_held_rules_outside_test_code() {
    let notices = |findings: &[Finding]| summary(findings, None).notices;
    let mut found = findings(true);
    assert_eq!(notices(&found), [format!("{HELD_LINE}{SUMMARY_OPTION}")]);
    for f in found.iter_mut().filter(|f| f.rule_id == "py.ssrf") {
        f.scope = FindingScope::Test;
    }
    assert_eq!(
        notices(&found),
        [format!(
            "Held for review: 1 finding of a rule that still raises more false alarms than real \
             findings on ordinary code (1 py.valve-left-open).{SUMMARY_OPTION}"
        )]
    );
    assert!(notices(&findings(false)).is_empty());
}

/// The report of a diff scan has the selected findings only, so the sentence beside it speaks of
/// those: the held findings a change did not touch would hide the one it added.
#[test]
fn the_summary_of_a_diff_scan_counts_the_held_findings_it_selected() {
    let found = findings(true);
    let said = |rules: &[&str]| {
        let mut scope: DiffScope = serde_json::from_value(json!({
            "source": "changed-files",
            "state": "applied",
            "changed_files": 1,
            "whole_files": 1,
            "changed_lines": 0,
            "total_findings": found.len(),
            "selected": found
                .iter()
                .filter(|f| rules.contains(&f.rule_id.as_str()))
                .map(|f| json!({"occurrence_id": f.occurrence_id}))
                .collect::<Vec<_>>(),
        }))
        .unwrap();
        scope.sort();
        let summary = summary(&found, Some(&scope));
        let selected = summary.diff.expect("a diff scan says what it selected");
        assert_eq!(selected.selected.total, rules.len() as u64);
        // The counts of the summary stay those of the whole tree.
        assert_eq!(summary.findings.total, 4);
        summary.notices
    };
    assert_eq!(said(&HELD), [format!("{HELD_LINE}{SUMMARY_OPTION}")]);
    assert_eq!(
        said(&["py.valve-left-open", "py.valve-forced"]),
        [format!(
            "Held for review: 1 finding of a rule that still raises more false alarms than real \
             findings on ordinary code (1 py.valve-left-open).{SUMMARY_OPTION}"
        )]
    );
    assert!(said(&["py.valve-forced"]).is_empty());
}

/// Whichever shipped rules carry the mark, none or many, a scan by the engine binary obeys it.
#[test]
fn a_scan_applies_the_marks_of_the_shipped_rules() {
    let held = HeldRules::of(&SpecSet::builtin().unwrap(), &hunterkai_misuse::rules());
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
    let state = State::new();
    let mut client = Client::start();
    client.initialize(state.path());
    let result = client.ok("scan", json!({"root": fixtures}));
    let (found, _) = stored(&state.run(result["scan_id"].as_str().unwrap()));
    assert!(!found.is_empty());
    for f in &found {
        let (rule, tier) = (&f.rule_id, f.tier);
        let at_most_plausible = tier.rank() >= Tier::Plausible.rank();
        let every_finding = held.held(rule) == HeldForReview::All;
        assert!(at_most_plausible || !every_finding, "{rule}: {tier:?}");
        let by_rule = f.blocking_cause == Some(BlockingCause::HeldRule);
        assert!(!by_rule || !held.held(rule).is_none(), "{rule} is not held");
    }
    let production = found.iter().filter(|f| f.scope != FindingScope::Test);
    let said: Vec<&str> = result["summary"]["notices"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|n| n.starts_with("Held for review"))
        .collect();
    let expected = hunterkai_report::held_rules_statement(production, &held.through_functions());
    assert_eq!(said, expected.iter().collect::<Vec<_>>());
}

#[test]
fn a_finding_keeps_its_id_and_its_evidence_when_the_mark_of_its_rule_changes() {
    let (plain, marked) = (findings(false), findings(true));
    let (plain, marked) = (by_rule(&plain), by_rule(&marked));
    assert_eq!(plain.len(), marked.len());
    for (rule, f) in &plain {
        // Everything but the tier, its cause and the number in the report is the same.
        let mut same = (*marked[rule]).clone();
        same.id = f.id.clone();
        same.tier = f.tier;
        same.blocking_cause = f.blocking_cause;
        assert_eq!(&same, *f, "{rule}");
    }
}

#[test]
fn dismissals_and_baselines_outlive_the_mark_and_its_removal() {
    for reviewed_marked in [false, true] {
        let reviewed = findings(reviewed_marked);
        let reviewed = by_rule(&reviewed);
        let (dismissed, accepted) = (reviewed["py.ssrf"], reviewed["py.valve-left-open"]);
        let tree = Tree::new();
        let dismissal = Dismissal {
            occurrence_id: dismissed.occurrence_id.clone(),
            cone_signature: dismissed.cone_signature.clone(),
            guards: Vec::new(),
            sanitizers: Vec::new(),
            disposition: Disposition::HumanDismissed,
            reason: "The station is on a list.".into(),
            author: "reviewer".into(),
            time: "2026-01-01T00:00:00Z".into(),
            engine_version: String::new(),
            confirmation: String::new(),
            scope: dismissed.scope,
        };
        write_dismissal(tree.path(), &dismissal).unwrap();
        let entry = BaselineEntry {
            rule_id: accepted.rule_id.clone(),
            cone_signature: accepted.cone_signature.clone(),
            added_at: String::new(),
            added_by: String::new(),
            scope: accepted.scope,
        };
        let mut baseline = Baseline::default();
        baseline
            .findings
            .insert(accepted.occurrence_id.clone(), entry);
        write_baseline(tree.path(), &baseline).unwrap();

        let mut now = findings(!reviewed_marked);
        let notes = InTree::load(tree.path(), true).apply(&mut now, &BTreeMap::new());
        assert!(notes.is_empty(), "{notes:?}");
        let states: Vec<(&str, Disposition)> = by_rule(&now)
            .into_iter()
            .map(|(rule, f)| (rule, f.disposition))
            .collect();
        assert_eq!(
            states,
            [
                ("py.command-injection", Disposition::Open),
                ("py.ssrf", Disposition::HumanDismissed),
                ("py.valve-forced", Disposition::Open),
                ("py.valve-left-open", Disposition::Baselined),
            ]
        );
    }
}

#[test]
fn every_format_treats_a_held_finding_as_any_plausible_one() {
    let found = findings(true);
    let place = |rule: &str| {
        let f = by_rule(&found)[rule];
        format!("{PATH}:{}", f.location.span.start_line)
    };
    for format in [ReportFormat::Text, ReportFormat::Markdown] {
        // Markdown escapes the hyphens and dots of a sentence.
        let plain = |show| report(format, &found, show).replace('\\', "");
        let default = plain(None);
        assert!(default.contains("Not listed: 2 Plausible."), "{default}");
        assert!(
            default.contains(&format!("{HELD_LINE} --show plausible lists them.")),
            "{default}"
        );
        let shown = plain(Some(&[Tier::Plausible]));
        assert!(shown.contains(HELD_LINE), "{shown}");
        for rule in HELD {
            assert!(!default.contains(&place(rule)), "{rule}: {default}");
            assert!(shown.contains(&place(rule)), "{rule}: {shown}");
        }
        assert!(shown.contains(BlockingCause::HeldRule.label()), "{shown}");
        let unmarked = report(format, &findings(false), None);
        assert!(!unmarked.contains("Held for review"), "{unmarked}");
    }

    let json: Value = serde_json::from_str(&report(ReportFormat::Json, &found, None)).unwrap();
    let held: Vec<&str> = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["blocking_cause"] == "held-rule" && f["tier"] == "plausible")
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert_eq!(held.len(), 2, "{json}");
    assert!(HELD.iter().all(|r| held.contains(r)), "{held:?}");

    let results = |show| {
        let sarif: Value =
            serde_json::from_str(&report(ReportFormat::Sarif, &found, show)).unwrap();
        let mut rules: Vec<String> = sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["ruleId"].as_str().unwrap().to_string())
            .collect();
        rules.sort();
        rules
    };
    assert_eq!(results(None), ["py.command-injection", "py.valve-forced"]);
    assert_eq!(results(Some(&[Tier::Plausible])), HELD);

    let failing = |tiers: &[Tier]| -> Vec<&str> {
        let tiers = tiers.iter().copied().collect();
        gate::failing(&found, &ScanMeta::default(), &tiers)
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect()
    };
    assert_eq!(failing(&[Tier::Candidate]), ["py.command-injection"]);
    assert_eq!(failing(&[Tier::Plausible]).len(), 2);

    for rule in HELD {
        let text = explain(by_rule(&found)[rule], &[], ExplainOptions::default());
        assert!(text.contains(BlockingCause::HeldRule.label()), "{text}");
    }
}
