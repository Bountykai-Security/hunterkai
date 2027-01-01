//! Reports of diff scans: every format lists the selected findings only, says what the scan was
//! compared with and how many findings it leaves out, escapes the base, never claims that
//! nothing changed when the base could not be read, and the CI gate counts new findings only.

// Test helpers outside `#[test]` functions unwrap freely: a failure is a test failure.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use hunterkai_core::config::Mode;
use hunterkai_core::ledger::{CoverageLedger, FileRow, FileStatus, LayerRow, SkipRule};
use hunterkai_core::record::{Finding, Location};
use hunterkai_core::{
    AttemptOutcome, ClaimType, Disposition, FileKind, PathCondition, Span, Tier, VulnClass,
};
use hunterkai_report::escape::is_unsafe_char;
use hunterkai_report::gate::{default_diff_fail_on, fail_on_tiers, failing, hides_changes};
use hunterkai_report::{
    BaseResults, BaseResultsState, DiffScope, DiffSource, DiffState, ReportInput, ScanMeta,
    SelectedFinding, SkippedChange, SkippedChanges, render_json, render_markdown, render_sarif,
    render_text,
};
use serde_json::Value;

fn finding(n: u32, tier: Tier, path: &str, line: u32) -> Finding {
    let class = if tier == Tier::MisusePresent {
        VulnClass::WeakCrypto
    } else {
        VulnClass::SqlInjection
    };
    Finding {
        id: format!("HK-{n:04}"),
        occurrence_id: format!("hk1-{n:024x}"),
        rule_id: format!("test.{}", class.id()),
        class,
        cwe: class.cwe().to_vec(),
        severity: class.default_severity(),
        claim_type: if tier == Tier::MisusePresent {
            ClaimType::Misuse
        } else {
            ClaimType::Flow
        },
        tier,
        blocking_cause: None,
        edge_tier: None,
        title: format!("{}: test finding {n}", class.title()),
        message: "A test finding.".into(),
        location: Location {
            path: path.into(),
            span: Span {
                start_byte: line * 10,
                end_byte: line * 10 + 5,
                start_line: line,
                start_col: 1,
                end_line: line,
                end_col: 6,
            },
            symbol: None,
            snippet: None,
        },
        source: None,
        witness: Vec::new(),
        atoms: Vec::new(),
        guards_on_chop: Vec::new(),
        sanitizers_on_chop: Vec::new(),
        cone_signature: "cone1-000000000000000000000000".into(),
        region_complete: true,
        path_condition: PathCondition::Unchecked,
        attempt: AttemptOutcome::NotAttempted,
        disposition: Disposition::Open,
        alt_witnesses: 0,
        other_sources: vec![],
        fix_note: class.id().into(),
        precision: "unmeasured".into(),
        secret: None,
        scope: Default::default(),
    }
}

/// Four findings: HK-0001 (misuse) and HK-0002 (candidate) are selected, HK-0003 and HK-0004
/// lie outside the change.
fn findings() -> Vec<Finding> {
    vec![
        finding(1, Tier::MisusePresent, "app/auth.py", 4),
        finding(2, Tier::Candidate, "app/db.py", 12),
        finding(3, Tier::Candidate, "app/old.py", 30),
        finding(4, Tier::Plausible, "app/old.py", 40),
    ]
}

fn ledger() -> CoverageLedger {
    let mut l = CoverageLedger {
        schema: hunterkai_core::SCHEMA_VERSION.into(),
        files: ["app/auth.py", "app/db.py", "app/old.py"]
            .into_iter()
            .map(|p| FileRow {
                path: p.into(),
                kind: FileKind::from_path(p),
                size: 10,
                hash: None,
                status: FileStatus::Analysed,
            })
            .collect(),
        ..CoverageLedger::default()
    };
    l.recompute_totals();
    l
}

fn selected(n: u32, touches: bool, new_since_base: bool, in_base: bool) -> SelectedFinding {
    SelectedFinding {
        occurrence_id: format!("hk1-{n:024x}"),
        touches_change: touches,
        new_since_base,
        in_base,
        plausible_in_base: false,
        new_places: Vec::new(),
    }
}

fn scope(base: &str) -> DiffScope {
    let mut s = DiffScope {
        source: DiffSource::Git,
        base: Some(base.into()),
        base_commit: Some("0123456789abcdef0123456789abcdef01234567".into()),
        state: DiffState::Applied,
        reason: None,
        changed_files: 2,
        changed_source_files: Some(2),
        whole_files: 1,
        changed_lines: 3,
        skipped_changes: SkippedChanges::default(),
        unread_workflows: SkippedChanges::default(),
        unmatched_entries: 0,
        invalid_entries: 0,
        unmatched_names: Vec::new(),
        base_results: BaseResults::default(),
        total_findings: 4,
        selected: vec![
            selected(2, true, false, false),
            selected(1, true, false, false),
        ],
    };
    s.sort();
    s
}

fn meta(diff: Option<DiffScope>) -> ScanMeta {
    ScanMeta {
        scan_id: "s-diff".into(),
        engine_version: "0.1.0".into(),
        spec_hash: "0123456789abcdef".into(),
        root_name: "demo".into(),
        started_at: "2026-11-11T10:00:00Z".into(),
        finished_at: "2026-11-11T10:00:01Z".into(),
        wall_ms: 1000,
        mode: Mode::Offline,
        diff,
        ..ScanMeta::default()
    }
}

fn sarif(input: &ReportInput<'_>) -> Value {
    serde_json::from_str(&render_sarif(input).unwrap().output).unwrap()
}

fn json(input: &ReportInput<'_>) -> Value {
    serde_json::from_str(&render_json(input).unwrap().output).unwrap()
}

#[test]
fn every_format_lists_only_the_selected_findings() {
    let f = findings();
    let l = ledger();
    let input = ReportInput::new(&f, &l, meta(Some(scope("origin/main"))));
    let text = render_text(&input, false).unwrap();
    assert!(text.output.contains("HK-0001") && text.output.contains("HK-0002"));
    assert!(!text.output.contains("HK-0003") && !text.output.contains("HK-0004"));
    assert!(
        text.output.contains(
            "Diff scan against origin/main (merge base 0123456789ab): 2 changed files (1 in \
             whole, 3 changed lines in the others). Listing the findings whose evidence touches \
             the change: 2 of 4 findings in the whole tree."
        ),
        "{}",
        text.output
    );
    assert!(text.output.contains("change: touches the change"));
    assert!(
        !text.output.contains("Plausible"),
        "the plausible finding outside the change is not even counted"
    );
    assert_eq!(text.listed, 2);

    let md = render_markdown(&input).unwrap().output;
    assert!(
        md.contains("**Diff scan.** Diff scan against origin/main"),
        "{md}"
    );
    assert!(md.contains("- **Change:** touches the change"));
    assert!(!md.contains("HK-0003"));

    let doc = sarif(&input);
    let run = &doc["runs"][0];
    let results = run["results"].as_array().unwrap();
    let ids: Vec<&str> = results
        .iter()
        .map(|r| r["properties"]["hk.id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["HK-0001", "HK-0002"]);
    let p = &run["properties"]["hk.diff"];
    assert_eq!(p["source"], "git");
    assert_eq!(p["state"], "applied");
    assert_eq!(p["base"], "origin/main");
    assert_eq!(p["base_commit"], "0123456789abcdef0123456789abcdef01234567");
    assert_eq!(
        (p["selected"].as_u64(), p["outside"].as_u64()),
        (Some(2), Some(2))
    );
    assert_eq!(p["total_findings"], 4);
    assert_eq!(results[0]["properties"]["hk.diff"]["touches_change"], true);
    assert_eq!(results[0]["properties"]["hk.diff"]["counts_as_new"], true);
    assert!(results[0].get("baselineState").is_none(), "no base results");

    let j = json(&input);
    let records: Vec<&str> = j["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(records, vec!["HK-0001", "HK-0002"]);
    assert_eq!(j["summary"]["outside_diff"], 2);
    assert_eq!(j["diff"]["state"], "applied");
    assert_eq!(j["diff"]["selected"].as_array().unwrap().len(), 2);
}

#[test]
fn a_full_scan_is_unchanged_by_the_diff_machinery() {
    let f = findings();
    let l = ledger();
    let input = ReportInput::new(&f, &l, meta(None));
    let text = render_text(&input, false).unwrap().output;
    assert!(!text.contains("Diff scan"));
    assert!(text.contains("HK-0003"));
    let doc = sarif(&input);
    assert!(doc["runs"][0]["properties"].get("hk.diff").is_none());
    assert!(json(&input).get("diff").is_none());
}

#[test]
fn an_unreadable_base_lists_every_finding_and_says_why() {
    let f = findings();
    let l = ledger();
    let mut s = scope("origin/main");
    s.state = DiffState::BaseUnavailable;
    s.base_commit = None;
    s.reason = Some("git was not found on the search path".into());
    s.changed_files = 0;
    s.whole_files = 0;
    s.changed_lines = 0;
    s.selected = (1..=4).map(|n| selected(n, false, false, false)).collect();
    s.sort();
    let input = ReportInput::new(&f, &l, meta(Some(s)));
    let text = render_text(&input, false).unwrap().output;
    assert!(
        text.contains(
            "Diff scan against origin/main: the change set could not be read (git was not found \
             on the search path). Every finding of the tree is listed"
        ),
        "{text}"
    );
    assert!(text.contains("HK-0003"));
    assert!(text.contains("change: the change set could not be read"));
    for out in [
        text.clone(),
        render_markdown(&input).unwrap().output,
        render_sarif(&input).unwrap().output,
        render_json(&input).unwrap().output,
    ] {
        let lower = out.to_lowercase();
        assert!(!lower.contains("no new finding"), "{out}");
        assert!(!lower.contains("unchanged"), "{out}");
    }
    let doc = sarif(&input);
    let run = &doc["runs"][0];
    assert_eq!(
        run["results"].as_array().unwrap().len(),
        3,
        "the shown tiers"
    );
    let notes = run["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    let warning = notes
        .iter()
        .find(|n| n["descriptor"]["id"] == "hk.diff.base-unavailable")
        .unwrap();
    assert_eq!(warning["level"], "warning");
    assert_eq!(run["properties"]["hk.diff"]["state"], "base-unavailable");
    assert_eq!(
        run["properties"]["hk.diff"]["reason"],
        "git was not found on the search path"
    );
}

#[test]
fn a_change_that_touches_no_finding_never_reads_as_clean() {
    let f = findings();
    let l = ledger();
    let mut s = scope("origin/main");
    s.selected.clear();
    let input = ReportInput::new(&f, &l, meta(Some(s)));
    let text = render_text(&input, false).unwrap().output;
    assert!(text.contains("2 changed files"), "{text}");
    assert!(
        text.contains(
            "No finding to list: all 4 findings of the tree lie outside the change (a full scan \
             lists them). This does not mean the code is secure."
        ),
        "{text}"
    );
    assert!(!text.contains("No findings in"), "{text}");
    let md = render_markdown(&input).unwrap().output;
    assert!(md.contains("No finding to list"), "{md}");
    let doc = sarif(&input);
    let msg = doc["runs"][0]["properties"]["hk.zero_finding_message"]
        .as_str()
        .unwrap();
    assert!(
        msg.starts_with("No finding to list: all 4 findings"),
        "{msg}"
    );
    assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 0);
    let j = json(&input);
    assert!(
        j["summary"]["zero_finding_message"]
            .as_str()
            .unwrap()
            .ends_with("This does not mean the code is secure.")
    );
}

/// The scan knows only the changed files it analysed: a change to a file it left out is not
/// "no Python or JavaScript/TypeScript file".
#[test]
fn a_change_to_files_the_scan_left_out_says_that_files_were_left_out() {
    let f = findings();
    let mut l = ledger();
    let mut s = scope("origin/main");
    s.changed_files = 0;
    s.changed_source_files = Some(0);
    s.selected.clear();
    let first = "Nothing in this change was analysed as code: it adds or edits no Python or \
                 JavaScript/TypeScript file that this scan analysed, and no listed finding \
                 touches it.";
    let last = " The rest of the tree has 4 findings (a full scan lists them). This does not mean \
                the code is secure.";
    let text = |l: &CoverageLedger| {
        let input = ReportInput::new(&f, l, meta(Some(s.clone())));
        render_text(&input, false).unwrap().output
    };
    assert!(text(&l).contains(&format!("{first}{last}")), "{}", text(&l));

    // Files of another language never hold what a reader of a pull request looks for here.
    let skipped = |path: &str, rule| FileRow {
        path: path.into(),
        kind: FileKind::from_path(path),
        size: 1,
        hash: None,
        status: FileStatus::Skipped { rule },
    };
    l.files
        .push(skipped("README.md", SkipRule::UnsupportedLanguage));
    l.recompute_totals();
    assert!(text(&l).contains(&format!("{first}{last}")), "{}", text(&l));

    l.files.push(skipped("web/app.min.js", SkipRule::Minified));
    l.files.push(skipped("web/big.js", SkipRule::TooLarge));
    l.recompute_totals();
    let left_out = " Of the whole tree, 3 files were left out: minified (1), too large (1), \
                    unsupported language (1).";
    assert!(
        text(&l).contains(&format!("{first}{left_out}{last}")),
        "{}",
        text(&l)
    );
}

/// Every format names the changed source files the scan left out, escaped. Only the ones an
/// ignore rule hides matter to the gate.
#[test]
fn every_format_names_the_changed_source_files_that_were_left_out() {
    let f = findings();
    let l = ledger();
    let skipped = |path: &str, rule| SkippedChange {
        path: path.into(),
        status: FileStatus::Skipped { rule },
        files: None,
    };
    let bundle = skipped("web/app.min.js", SkipRule::Minified);
    let hidden = skipped("app/<b>\u{1b}[31m.py", SkipRule::GitIgnored);
    for (changes, sentence, level, fails) in [
        (
            vec![bundle.clone()],
            "1 changed source file was not analysed: web/app.min.js (minified).",
            "note",
            false,
        ),
        (
            vec![bundle, hidden],
            "2 changed source files were not analysed: ",
            "warning",
            true,
        ),
    ] {
        let mut s = scope("origin/main");
        s.skipped_changes = SkippedChanges::of(changes);
        let m = meta(Some(s));
        assert_eq!(hides_changes(&m), fails);
        let input = ReportInput::new(&f, &l, m);
        let text = render_text(&input, false).unwrap().output;
        assert!(text.contains(sentence), "{text}");
        let md = render_markdown(&input).unwrap().output;
        assert!(md.contains(&sentence[..34]), "{md}");
        assert!(!md.contains("<b>"), "{md}");
        let doc = sarif(&input);
        let run = &doc["runs"][0];
        let notes = run["invocations"][0]["toolExecutionNotifications"]
            .as_array()
            .unwrap();
        let note = notes
            .iter()
            .find(|n| n["descriptor"]["id"] == "hk.diff.skipped-changes")
            .unwrap();
        assert_eq!(note["level"], level);
        assert!(note["message"]["text"].as_str().unwrap().contains(sentence));
        let property = &run["properties"]["hk.diff"]["skipped_changes"];
        assert_eq!(property["ignored"], u64::from(fails));
        let j = json(&input);
        assert_eq!(&j["diff"]["skipped_changes"], property);
        let said = j["summary"]["skipped_changes_statement"].as_str().unwrap();
        assert!(said.contains(sentence), "{said}");
        for out in [text, md, doc.to_string(), j.to_string()] {
            assert!(!out.contains('\u{1b}') && !out.contains("\\u001b"), "{out}");
        }
    }
}

#[test]
fn a_diff_report_says_when_the_search_for_flows_failed() {
    let f = findings();
    let mut l = ledger();
    l.layers = ["bind", "taint", "witness", "stored"]
        .map(|name| LayerRow {
            name: name.into(),
            state: "unavailable".into(),
            wall_ms: 0,
            work: 0,
        })
        .to_vec();
    let mut s = scope("origin/main");
    s.selected.clear();
    let input = ReportInput::new(&f, &l, meta(Some(s)));
    for out in [
        render_text(&input, false).unwrap().output,
        render_markdown(&input).unwrap().output,
    ] {
        assert!(
            out.contains("findings may be missing. No finding to list: "),
            "{out}"
        );
    }
}

#[test]
fn base_results_mark_new_and_existing_findings() {
    let f = findings();
    let l = ledger();
    let mut s = scope("origin/main");
    s.base_results = BaseResults {
        state: BaseResultsState::Read,
        findings: 7,
        reason: None,
    };
    s.selected = vec![
        selected(1, true, false, true),
        selected(2, true, true, false),
        selected(3, false, true, false),
    ];
    s.sort();
    let input = ReportInput::new(&f, &l, meta(Some(s.clone())));
    let text = render_text(&input, false).unwrap().output;
    assert!(
        text.contains("or that are new since the base results: 3 of 4 findings"),
        "{text}"
    );
    assert!(text.contains("Base results: 7 findings read"), "{text}");
    assert!(text.contains("change: touches the change; also in the base results"));
    assert!(text.contains("change: new since the base results"));
    let doc = sarif(&input);
    let states: Vec<(&str, &str)> = doc["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["properties"]["hk.id"].as_str().unwrap(),
                r["baselineState"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        states,
        vec![
            ("HK-0001", "unchanged"),
            ("HK-0002", "new"),
            ("HK-0003", "new")
        ]
    );
    assert_eq!(doc["runs"][0]["properties"]["hk.diff"]["new"], 2);

    // Incomplete base results: a finding they hold is unchanged, nothing else is called new.
    s.base_results.state = BaseResultsState::Incomplete;
    s.base_results.reason = Some("the report lists 5 of 9 findings".into());
    let input = ReportInput::new(&f, &l, meta(Some(s)));
    let doc = sarif(&input);
    let results = doc["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results[0]["baselineState"], "unchanged");
    assert!(results[1].get("baselineState").is_none());
    let notes = doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert!(
        notes
            .iter()
            .any(|n| n["descriptor"]["id"] == "hk.diff.base-results")
    );
}

#[test]
fn a_hostile_base_name_is_escaped_in_every_format() {
    let f = findings();
    let l = ledger();
    let hostile = "evil\u{1b}[31m\u{202e}@someone/**x**`";
    let mut s = scope(hostile);
    s.state = DiffState::BaseUnavailable;
    s.reason = Some(format!(
        "the base revision {hostile} does not name a commit"
    ));
    let input = ReportInput::new(&f, &l, meta(Some(s)));
    for (name, out) in [
        ("text", render_text(&input, false).unwrap().output),
        ("markdown", render_markdown(&input).unwrap().output),
        ("sarif", render_sarif(&input).unwrap().output),
        ("json", render_json(&input).unwrap().output),
    ] {
        assert!(
            !out.chars().any(|c| c != '\n' && is_unsafe_char(c)),
            "{name} carries a raw control character"
        );
        assert!(out.contains("evil"), "{name}");
    }
    let md = render_markdown(&input).unwrap().output;
    assert!(!md.contains(" @someone"), "a mention stays inert: {md}");
}

#[test]
fn the_reason_of_a_base_that_cannot_be_read_is_printed_in_full() {
    let f = findings();
    let l = ledger();
    let base = "release/".to_string() + &"2026-".repeat(20);
    let mut s = scope(&base);
    s.state = DiffState::BaseUnavailable;
    let how = "HunterKai never fetches, so the base must be fetched first (a CI checkout needs its \
               full history, for example)";
    s.reason = Some(format!(
        "the base revision {base} does not name a commit in the local repository (git said: \
         fatal: Needed a single revision); {how}"
    ));
    let input = ReportInput::new(&f, &l, meta(Some(s)));
    for (name, out) in [
        ("text", render_text(&input, false).unwrap().output),
        ("markdown", render_markdown(&input).unwrap().output),
        ("sarif", render_sarif(&input).unwrap().output),
        ("json", render_json(&input).unwrap().output),
    ] {
        assert!(out.contains(how), "{name}: {out}");
    }
}

#[test]
fn the_gate_counts_open_new_findings_of_the_chosen_tiers() {
    let mut f = findings();
    let l = ledger();
    let _ = &l;
    let tiers = default_diff_fail_on();

    // A full scan without --fail-on fails on nothing; with it, on every open match.
    let full = meta(None);
    assert!(fail_on_tiers(None, &full).is_empty());
    let candidate: BTreeSet<Tier> = [Tier::Candidate].into_iter().collect();
    let ids = |v: Vec<&Finding>| v.into_iter().map(|f| f.id.clone()).collect::<Vec<_>>();
    assert_eq!(
        ids(failing(&f, &full, &candidate)),
        vec!["HK-0002", "HK-0003"]
    );

    // A diff scan: only selected findings, and by default candidate and stronger.
    let mut s = scope("origin/main");
    let diff = meta(Some(s.clone()));
    assert_eq!(fail_on_tiers(None, &diff), tiers);
    assert_eq!(ids(failing(&f, &diff, &tiers)), vec!["HK-0001", "HK-0002"]);

    // A finding the base results hold is not new.
    s.selected = vec![
        selected(1, true, false, true),
        selected(2, true, false, false),
    ];
    s.sort();
    let diff = meta(Some(s.clone()));
    assert_eq!(ids(failing(&f, &diff, &tiers)), vec!["HK-0002"]);

    // Baselined and dismissed findings never count.
    f[1].disposition = Disposition::Baselined;
    assert!(failing(&f, &diff, &tiers).is_empty());
    f[1].disposition = Disposition::HumanDismissed;
    assert!(failing(&f, &diff, &tiers).is_empty());
    f[1].disposition = Disposition::Open;

    // An unreadable base selects everything, so the gate fails on every match.
    s.state = DiffState::BaseUnavailable;
    s.selected = (1..=4).map(|n| selected(n, false, false, false)).collect();
    s.sort();
    let down = meta(Some(s));
    assert_eq!(
        ids(failing(&f, &down, &tiers)),
        vec!["HK-0001", "HK-0002", "HK-0003"]
    );
    assert!(
        failing(&f, &down, &BTreeSet::new()).is_empty(),
        "--fail-on none"
    );
}

#[test]
fn diff_reports_are_deterministic() {
    let f = findings();
    let l = ledger();
    let input = ReportInput::new(&f, &l, meta(Some(scope("origin/main"))));
    let mut reversed = f.clone();
    reversed.reverse();
    let again = ReportInput::new(&reversed, &l, meta(Some(scope("origin/main"))));
    for (a, b) in [
        (render_text(&input, false), render_text(&again, false)),
        (render_markdown(&input), render_markdown(&again)),
        (render_sarif(&input), render_sarif(&again)),
        (render_json(&input), render_json(&again)),
    ] {
        assert_eq!(a.unwrap().output, b.unwrap().output);
    }
}
