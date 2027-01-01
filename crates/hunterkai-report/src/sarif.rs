//! SARIF 2.1.0.
//!
//! * One rule per `rule_id`, with a name, a short description (the class title), the whole text of
//!   its fix note as help ([`crate::fix_notes`]), and the properties `security-severity` and `tags`
//!   (`security`, `external/cwe/cwe-<n>`).
//! * Results: Validated, Validated · policy and misuse findings from `show` are `kind: fail`,
//!   `level: warning`; every other included finding is `kind: review`, `level: note`. A result
//!   carries a repository-relative URI, a region in character columns (`columnKind:
//!   unicodeCodePoints`, converted through the [`LineSource`] or the line shapes recorded with
//!   the run, [`ScanMeta::columns`](crate::ScanMeta::columns)), `codeFlows` built from the
//!   witness, `partialFingerprints.primaryLocationLineHash` set to the occurrence id, and `hk.*`
//!   properties. A result a judge objected to carries `hk.dispute` (the mechanism, the cited
//!   place when located, the engine's reason, and whether the engine certified the objection);
//!   results without a judgement are unchanged.
//! * No message holds a link: the names and the code it quotes come from the scanned project
//!   ([`escape::sarif_message`]).
//! * Coverage problems (crashed, capped and partial files, skip counts, layers that did not run,
//!   unmodelled library calls, caps) are `invocations[0].toolExecutionNotifications`, never
//!   results. A layer that left work out is a warning; a layer row of a bound past which the
//!   analysis gave a coarser answer (`coarser:<stage>:<bound>`) is a note, since what it counts
//!   was still analysed. So is the row of an assumption ([`ASSUMPTION_LAYERS`]), where nothing
//!   was cut; its message says what was assumed. `run.properties` holds the ledger totals.
//! * A diff scan emits its selected findings only. `run.properties["hk.diff"]` says it is a diff
//!   scan, against what, and how many findings of the tree it leaves out; each result's
//!   `hk.diff` property says why it was selected, and with complete base results its
//!   `baselineState` is `new` or `unchanged`. A change set that could not be read is a warning
//!   notification (`hk.diff.base-unavailable`), and the results are then every finding. The
//!   changed source files the scan left out are named by the property and by one notification
//!   (`hk.diff.skipped-changes`), a warning when an ignore rule of the repository hides any.
//! * Given the scan's route inventory, `run.properties["hk.routes"]` carries it, whole or as a
//!   bounded summary that points at the run's `inventory.json` ([`crate::routes`]). Routes and
//!   Assist pointers are never results.
//! * The web frameworks in use that have no model are named by one warning notification
//!   (`hk.coverage.unmodelled-framework`) and by `run.properties["hk.unmodelled_frameworks"]`.
//! * `invocations[0].executionSuccessful` is false when a stage of the scan failed and left
//!   findings out, and one error notification for each such stage (`hk.scan.stage-failed`), before
//!   all others, says what is missing ([`crate::failures`]). A single file on which the analysis
//!   crashed has its own error notification and does not make the scan a failure.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use hunterkai_core::ledger::{FileStatus, LayerRow, PartialReason};
use hunterkai_core::record::{Finding, Location, StepKind};
use hunterkai_core::{ClaimType, Disposition, Severity, Span, Tier, VulnClass};
use serde_json::{Map, Value, json};

use crate::columns::{ColumnTable, LineSource, char_columns};
use crate::diff::{BaseResultsState, DiffScope, DiffState};
use crate::escape::{self, MACHINE};
use crate::fix_notes;
use crate::machine::{self, Items, Step};
use crate::numbers::{ColumnNo, Count, CweId, LineNo, Measurement, Precision};
use crate::routes::{self, RoutesInput, SARIF_ROUTE_LIMITS};
use crate::text::edge_id;
use crate::view::{self, View};
use crate::{
    RenderNote, ReportError, ReportInput, Written, failures, ignored, mode_id, other_places,
    step_text, unmodelled,
};

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Per-file coverage notifications before the rest are summarised.
const MAX_FILE_NOTIFICATIONS: usize = 500;

/// Partial ranges listed per file.
const MAX_RANGES: usize = 10;

/// Unmodelled library calls listed.
const MAX_UNMODELLED: usize = 50;

/// Witness steps in a thread flow before the middle is elided.
const MAX_FLOW_STEPS: usize = 200;

fn to_value<T: serde::Serialize>(x: T) -> Value {
    serde_json::to_value(x).unwrap_or(Value::Null)
}

/// `py.sql-injection` → `PySqlInjection`.
fn rule_name(rule_id: &str) -> String {
    let mut out = String::new();
    for part in rule_id.split(|c: char| !c.is_ascii_alphanumeric()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    if out.is_empty() {
        out.push_str("Rule");
    }
    out
}

/// True for an RFC 3339 UTC timestamp such as `2026-11-11T10:00:00Z` or `…00.123Z`.
fn is_utc_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    let digits =
        |r: std::ops::Range<usize>| b.get(r).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    if b.len() < 20 || b.last() != Some(&b'Z') {
        return false;
    }
    let shape = digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && b[10] == b'T'
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19);
    let rest = &b[19..b.len() - 1];
    let fraction_ok = rest.is_empty()
        || (rest.len() >= 2 && rest[0] == b'.' && rest[1..].iter().all(u8::is_ascii_digit));
    shape && fraction_ok
}

/// Where character columns come from: the line text when the caller passed it, otherwise the
/// line shapes recorded with the run.
#[derive(Clone, Copy)]
struct Columns<'a> {
    lines: Option<&'a dyn LineSource>,
    table: &'a ColumnTable,
}

impl Columns<'_> {
    /// Character columns `(start, end)` of a span, or `None` when neither source knows them.
    fn of(&self, path: &str, span: &Span) -> Option<(u32, u32)> {
        char_columns(self.lines, path, span).or_else(|| self.table.char_columns(path, span))
    }
}

fn region(loc: &Location, cols: Columns<'_>) -> Map<String, Value> {
    let mut region = Map::new();
    let span = &loc.span;
    if span.start_line == 0 {
        return region;
    }
    region.insert("startLine".into(), to_value(LineNo(span.start_line)));
    if span.end_line >= span.start_line {
        region.insert("endLine".into(), to_value(LineNo(span.end_line)));
        if let Some((start, end)) = cols.of(&loc.path, span)
            && (span.end_line > span.start_line || end >= start)
        {
            region.insert("startColumn".into(), to_value(ColumnNo(start)));
            region.insert("endColumn".into(), to_value(ColumnNo(end)));
        }
    }
    region
}

/// A `physicalLocation`, or `None` when the record has no path.
fn physical(f: &Finding, loc: &Location, cols: Columns<'_>, snippet: bool) -> Option<Value> {
    if loc.path.is_empty() {
        return None;
    }
    let mut region = region(loc, cols);
    if snippet && !region.is_empty() {
        if let Some(s) = view::printable_snippet(f, loc) {
            region.insert(
                "snippet".into(),
                json!({ "text": escape::machine_text(s, MACHINE.snippet_chars) }),
            );
        } else if view::is_secret_finding(f) {
            region.insert("snippet".into(), json!({ "text": view::SECRET_SNIPPET }));
        }
    }
    let mut pl = json!({
        "artifactLocation": { "uri": escape::sarif_uri(&loc.path), "uriBaseId": "%SRCROOT%" }
    });
    if !region.is_empty() {
        pl["region"] = Value::Object(region);
    }
    Some(pl)
}

fn step_kinds(kind: StepKind) -> Option<&'static str> {
    match kind {
        StepKind::Source => Some("taint"),
        StepKind::Sink => Some("danger"),
        StepKind::Call => Some("call"),
        StepKind::Return => Some("return"),
        StepKind::Param
        | StepKind::Argument
        | StepKind::Assign
        | StepKind::Field
        | StepKind::Concat
        | StepKind::Propagate => None,
    }
}

fn code_flow(f: &Finding, cols: Columns<'_>) -> Option<Value> {
    if f.witness.is_empty() {
        return None;
    }
    let n = f.witness.len();
    let half = MAX_FLOW_STEPS / 2;
    let mut locations = Vec::new();
    for (i, step) in f.witness.iter().enumerate() {
        if n > MAX_FLOW_STEPS && i >= half && i < n - half {
            continue;
        }
        let kind = to_value(step.kind);
        let kind_text = kind.as_str().unwrap_or("step").to_string();
        let mut text = step_text(step);
        if text.is_empty() {
            text.clone_from(&kind_text);
        }
        let mut location = json!({
            "message": { "text": escape::sarif_message(&text, MACHINE.inline_chars) }
        });
        if let Some(pl) = physical(f, &step.location, cols, true) {
            location["physicalLocation"] = pl;
        }
        let mut tfl = json!({
            "location": location,
            "executionOrder": Count::of_len(i + 1),
            "properties": { "hk.step": kind_text, "hk.edge_tier": edge_id(step.edge) },
        });
        if !step.note.is_empty() {
            tfl["properties"]["hk.note"] =
                Value::String(escape::machine_text(&step.note, MACHINE.inline_chars));
        }
        if let Some(k) = step_kinds(step.kind) {
            tfl["kinds"] = json!([k]);
        }
        locations.push(tfl);
    }
    let mut flow = json!({ "threadFlows": [{ "locations": locations }] });
    if n > MAX_FLOW_STEPS {
        flow["message"] = json!({
            "text": format!(
                "{} of {} witness steps shown; the middle of the chain is elided.",
                Count::of_len(MAX_FLOW_STEPS),
                Count::of_len(n)
            )
        });
    }
    Some(flow)
}

fn suppressions(f: &Finding) -> Option<Value> {
    let justification = match (f.tier, f.disposition) {
        (Tier::Suppressed, _) => "suppressed with an engine certificate",
        (_, Disposition::RefutedWithEngineCertificate) => "refuted with an engine certificate",
        (_, Disposition::HumanDismissed) => "dismissed by a person",
        (_, Disposition::Baselined) => "accepted in the baseline",
        (_, Disposition::Open) => return None,
    };
    Some(json!([{
        "kind": "external",
        "status": "accepted",
        "justification": justification,
    }]))
}

/// The `hk.diff` property and `baselineState` of a result of a diff scan.
fn diff_marks(f: &Finding, scope: &DiffScope, r: &mut Value) {
    let Some(s) = scope.selection(&f.occurrence_id) else {
        return;
    };
    r["properties"]["hk.diff"] = json!({
        "touches_change": s.touches_change,
        "new_since_base": s.new_since_base,
        "in_base": s.in_base,
        "counts_as_new": s.counts_as_new(),
    });
    if s.plausible_in_base {
        r["properties"]["hk.diff"]["plausible_in_base"] = json!(true);
    }
    if !s.new_places.is_empty() {
        let places = s.new_places.iter().map(|l| {
            let path = escape::machine_text(&l.path, MACHINE.inline_chars);
            view::place(&path, l)
        });
        r["properties"]["hk.diff"]["new_places"] = places.collect();
    }
    let held = if s.counts_as_new() {
        "updated"
    } else {
        "unchanged"
    };
    match scope.base_results.state {
        BaseResultsState::Read => {
            r["baselineState"] = json!(if s.in_base { held } else { "new" });
        }
        BaseResultsState::Incomplete if s.in_base => {
            r["baselineState"] = json!(held);
        }
        BaseResultsState::Incomplete
        | BaseResultsState::NotGiven
        | BaseResultsState::Unreadable => {}
    }
}

/// `run.properties["hk.diff"]`.
fn diff_property(scope: &DiffScope, listed: u64, outside: u64) -> Value {
    let esc = |s: &str| escape::machine_text(s, MACHINE.inline_chars);
    let message = |s: &str| escape::machine_text(s, MACHINE.message_chars);
    let mut p = json!({
        "source": to_value(scope.source),
        "state": to_value(scope.state),
        "changed_files": Count(scope.changed_files),
        "whole_files": Count(scope.whole_files),
        "changed_lines": Count(scope.changed_lines),
        "total_findings": Count(scope.total_findings),
        "selected": Count(listed),
        "outside": Count(outside),
        "new": Count(scope.new_count()),
        "base_results": {
            "state": to_value(scope.base_results.state),
            "findings": Count(scope.base_results.findings),
        },
        "statement": scope.statement(listed, esc, message),
    });
    if let Some(base) = &scope.base {
        p["base"] = Value::String(esc(base));
    }
    if let Some(commit) = &scope.base_commit {
        p["base_commit"] = Value::String(esc(commit));
    }
    if let Some(reason) = &scope.reason {
        p["reason"] = Value::String(escape::machine_text(reason, MACHINE.message_chars));
    }
    if let Some(reason) = &scope.base_results.reason {
        p["base_results"]["reason"] =
            Value::String(escape::machine_text(reason, MACHINE.message_chars));
    }
    if !scope.skipped_changes.is_empty() {
        p["skipped_changes"] = to_value(&scope.skipped_changes);
    }
    if scope.unmatched_entries + scope.invalid_entries > 0 {
        p["unmatched_entries"] = to_value(Count(scope.unmatched_entries));
        p["invalid_entries"] = to_value(Count(scope.invalid_entries));
    }
    p
}

/// Where the data of a flow enters and which call it reaches, in the words of the text report.
/// The message of its record quotes the id of a spec atom, so it stands in the properties.
fn flow_message(f: &Finding) -> Option<String> {
    let source = f
        .source
        .as_ref()
        .filter(|_| f.claim_type == ClaimType::Flow)?;
    let at = |l: &Location| view::place(&escape::machine_text(&l.path, MACHINE.path_chars), l);
    let others = other_places(f).map(|n| format!(" and at {n}"));
    let condition = view::undecided_condition(f)
        .or_else(|| view::address_checks(f))
        .map(|c| format!("; {c}"));
    Some(format!(
        "Data enters at {}{} and reaches the dangerous call at {}{}.",
        at(source),
        others.unwrap_or_default(),
        at(&f.location),
        condition.unwrap_or_default()
    ))
}

fn result(f: &Finding, fail: bool, rule_index: usize, input: &ReportInput<'_>) -> Value {
    let cols = Columns {
        lines: input.lines,
        table: &input.meta.columns,
    };
    let label = view::finding_tier_label(f);
    let flow = flow_message(f);
    let message = format!(
        "{} ({label}). {}",
        f.title,
        flow.as_ref().unwrap_or(&f.message)
    );
    let mut props = json!({
        "hk.id": f.id,
        "hk.tier": view::tier_id(f.tier),
        "hk.tier_label": label,
        "hk.claim_type": to_value(f.claim_type),
        "hk.edge_tier": f.edge_tier.map_or("none", edge_id),
        "hk.configuration": input.meta.configuration,
        "hk.precision": Precision::current().to_string(),
        "hk.fix_note": f.fix_note,
        "hk.occurrence_id": f.occurrence_id,
        "hk.cone_signature": f.cone_signature,
        "hk.class": f.class.id(),
        "hk.severity": view::severity_id(f.severity),
        "hk.tier_reason": view::tier_reason(f, &input.meta),
        "hk.disposition": to_value(f.disposition),
        "hk.attempt": to_value(f.attempt),
        "hk.region_complete": f.region_complete,
        "hk.alt_witnesses": Count(u64::from(f.alt_witnesses)),
    });
    if flow.is_some() {
        props["hk.message"] =
            Value::String(escape::machine_text(&f.message, MACHINE.message_chars));
    }
    if let Some(cause) = f.blocking_cause {
        props["hk.blocking_cause"] = to_value(cause);
    }
    if let Some(masked) = view::masked_secret(f, |s| escape::machine_text(s, 64)) {
        props["hk.masked_secret"] = Value::String(masked);
    }
    // A finding a judge objected to carries the objection, certified or disputed.
    if let Some(o) = view::objection_of(input.objections, f) {
        props["hk.dispute"] = view::dispute_value(o);
    }
    let mut r = json!({
        "ruleId": f.rule_id,
        "ruleIndex": Count::of_len(rule_index),
        "kind": if fail { "fail" } else { "review" },
        "level": if fail { "warning" } else { "note" },
        "message": { "text": escape::sarif_message(&message, MACHINE.message_chars) },
        "partialFingerprints": { "primaryLocationLineHash": f.occurrence_id },
        "properties": props,
    });
    let mut location = Map::new();
    if let Some(pl) = physical(f, &f.location, cols, true) {
        location.insert("physicalLocation".into(), pl);
    }
    if let Some(sym) = f.location.symbol.as_deref().filter(|s| !s.is_empty()) {
        location.insert(
            "logicalLocations".into(),
            json!([{ "fullyQualifiedName": escape::machine_text(sym, MACHINE.inline_chars) }]),
        );
    }
    r["locations"] = if location.is_empty() {
        json!([])
    } else {
        json!([Value::Object(location)])
    };
    if let Some(src) = f.source.as_ref()
        && let Some(pl) = physical(f, src, cols, false)
    {
        r["relatedLocations"] = json!([{
            "id": Count(1),
            "physicalLocation": pl,
            "message": { "text": "where the data enters" },
        }]);
    }
    if let Some(flow) = code_flow(f, cols) {
        r["codeFlows"] = json!([flow]);
    }
    if let Some(s) = suppressions(f) {
        r["suppressions"] = s;
    }
    if let Some(scope) = &input.meta.diff {
        diff_marks(f, scope, &mut r);
    }
    r
}

struct RuleAgg<'a> {
    class: VulnClass,
    severity: Severity,
    cwe: BTreeSet<u32>,
    fix_note: &'a str,
    /// True when at least one included result of the rule is `kind: fail`.
    fail: bool,
}

/// The help of a rule: the whole text of its fix note, or the note's id when the engine ships no
/// note with that id.
fn rule_help(fix_note: &str) -> Value {
    match fix_notes::find(fix_note) {
        Some(note) => json!({ "text": note.text, "markdown": note.text }),
        None => json!({
            "text": format!("Fix note: {}", escape::machine_text(fix_note, 128)),
            "markdown": format!("Fix note: {}", escape::md_code_span(fix_note, 128, false)),
        }),
    }
}

fn rule(id: &str, agg: &RuleAgg<'_>) -> Value {
    let mut tags = vec!["security".to_string()];
    tags.extend(agg.cwe.iter().map(|c| CweId(*c).tag()));
    let cwes: Vec<String> = agg.cwe.iter().map(|c| CweId(*c).to_string()).collect();
    let full = if cwes.is_empty() {
        agg.class.title().to_string()
    } else {
        format!("{} ({})", agg.class.title(), cwes.join(", "))
    };
    json!({
        "id": id,
        "name": rule_name(id),
        "shortDescription": { "text": agg.class.title() },
        "fullDescription": { "text": full },
        "help": rule_help(agg.fix_note),
        "defaultConfiguration": { "level": if agg.fail { "warning" } else { "note" } },
        "properties": {
            "security-severity": agg.severity.security_severity(),
            "tags": tags,
        },
    })
}

fn partial_label(reason: PartialReason) -> &'static str {
    match reason {
        PartialReason::ParseErrors => "the parser reported errors",
        PartialReason::DepthLimit => "nesting went deeper than the depth limit",
        PartialReason::UnsupportedConstructs => "it uses constructs that are not modelled yet",
    }
}

fn notification(level: &str, id: &str, text: String, locations: Vec<Value>) -> Value {
    let mut n = json!({
        "level": level,
        "descriptor": { "id": id },
        "message": { "text": escape::sarif_message(&text, MACHINE.message_chars) },
    });
    if !locations.is_empty() {
        n["locations"] = Value::Array(locations);
    }
    n
}

fn file_location(path: &str, region: Option<Value>) -> Value {
    let mut pl =
        json!({ "artifactLocation": { "uri": escape::sarif_uri(path), "uriBaseId": "%SRCROOT%" } });
    if let Some(r) = region {
        pl["region"] = r;
    }
    json!({ "physicalLocation": pl })
}

/// The start of the name of a ledger layer row whose bound gave a coarser answer (a wider set,
/// a whole value) instead of leaving work out.
const COARSER_LAYER: &str = "coarser:";

/// The ledger layer rows of assumptions, each with what was assumed: the row counts the sink
/// values judged on it, and nothing was left out there.
pub const ASSUMPTION_LAYERS: [(&str, &str); 1] = [(
    "taint:assumed-base-url-prefix",
    "a value the analysis cannot read was assumed to be a base URL, so the text after it keeps \
     the tainted part out of the host",
)];

/// What the assumption row `name` assumed, if it is one.
fn assumption(name: &str) -> Option<&'static str> {
    ASSUMPTION_LAYERS
        .iter()
        .find(|(layer, _)| *layer == name)
        .map(|&(_, assumed)| assumed)
}

/// The notification level of a layer row that did not just run: a note for a coarser answer or
/// an assumption, a warning for a layer that left work out or did not run.
fn layer_level(name: &str) -> &'static str {
    if name.starts_with(COARSER_LAYER) || assumption(name).is_some() {
        "note"
    } else {
        "warning"
    }
}

/// The message of a layer row that did not just run.
fn layer_text(layer: &LayerRow) -> String {
    match assumption(&layer.name) {
        Some(assumed) => format!(
            "Assumption {}: for {} {}, {assumed}. Nothing was left out.",
            layer.name,
            Count(layer.work),
            Count(layer.work).plural("sink value", "sink values")
        ),
        None => format!("Analysis layer {}: {}.", layer.name, layer.state),
    }
}

fn notifications(v: &View<'_>, notes: &[RenderNote], unlocated: &[&Finding]) -> Vec<Value> {
    let ledger = v.input.ledger;
    let mut out = Vec::new();
    for failed in v.failures() {
        out.push(notification(
            "error",
            "hk.scan.stage-failed",
            failed.to_string(),
            Vec::new(),
        ));
    }
    if let Some(scope) = v.diff() {
        let esc = |s: &str| escape::machine_text(s, MACHINE.inline_chars);
        let listed = Count::of_len(v.findings.len()).0;
        if scope.state == DiffState::BaseUnavailable {
            out.push(notification(
                "warning",
                "hk.diff.base-unavailable",
                scope.statement(listed, esc, |s| {
                    escape::machine_text(s, MACHINE.message_chars)
                }),
                Vec::new(),
            ));
        }
        if let Some(line) = scope.skipped_statement(esc) {
            out.push(notification(
                if scope.skipped_changes.ignored > 0 {
                    "warning"
                } else {
                    "note"
                },
                "hk.diff.skipped-changes",
                line,
                Vec::new(),
            ));
        }
        if let Some(line) = scope.base_results_statement(esc)
            && scope.base_results.state != BaseResultsState::Read
        {
            out.push(notification(
                "note",
                "hk.diff.base-results",
                line,
                Vec::new(),
            ));
        }
    }
    for f in unlocated.iter().take(MAX_FILE_NOTIFICATIONS) {
        out.push(notification(
            "warning",
            "hk.report.no-location",
            format!(
                "Finding {} ({}, {}) has no location, so it is not a code-scanning result: {}",
                f.id,
                f.rule_id,
                view::finding_tier_label(f),
                f.title
            ),
            Vec::new(),
        ));
    }
    if unlocated.len() > MAX_FILE_NOTIFICATIONS {
        let more = Count::of_len(unlocated.len() - MAX_FILE_NOTIFICATIONS);
        out.push(notification(
            "warning",
            "hk.report.no-location",
            format!("{more} more findings have no location; the JSON report lists them."),
            Vec::new(),
        ));
    }
    let mut listed = 0usize;
    let mut more = 0u64;
    for row in &ledger.files {
        let (level, id, text, ranges) = match &row.status {
            FileStatus::Crashed { detail } => (
                "error",
                "hk.coverage.crashed",
                format!("The analysis crashed on this file: {detail}"),
                &[][..],
            ),
            FileStatus::Capped { stage, bound } => (
                "warning",
                "hk.coverage.capped",
                format!(
                    "A work bound was reached in stage {stage} ({bound}); the file was not fully analysed."
                ),
                &[][..],
            ),
            FileStatus::Partial { reason, ranges } => {
                let n = Count::of_len(ranges.len());
                let not_analysed = match ranges.is_empty() {
                    true => String::new(),
                    false => format!(
                        "; {n} {} not analysed",
                        n.plural("range was", "ranges were")
                    ),
                };
                (
                    "note",
                    "hk.coverage.partial",
                    format!(
                        "Partially analysed because {}{not_analysed}.",
                        partial_label(*reason)
                    ),
                    &ranges[..],
                )
            }
            FileStatus::Analysed | FileStatus::Skipped { .. } | FileStatus::NotAnalysed { .. } => {
                continue;
            }
        };
        if listed >= MAX_FILE_NOTIFICATIONS {
            more += 1;
            continue;
        }
        listed += 1;
        let mut locations = Vec::new();
        if ranges.is_empty() {
            locations.push(file_location(&row.path, None));
        } else {
            for r in ranges.iter().take(MAX_RANGES) {
                let region = json!({
                    "byteOffset": Count(u64::from(r.start)),
                    "byteLength": Count(u64::from(r.end.saturating_sub(r.start))),
                });
                locations.push(file_location(&row.path, Some(region)));
            }
        }
        out.push(notification(level, id, text, locations));
    }
    if more > 0 {
        out.push(notification(
            "warning",
            "hk.coverage.more",
            format!(
                "{} more crashed, capped or partially analysed {} are listed in the coverage ledger.",
                Count(more),
                Count(more).plural("file", "files")
            ),
            Vec::new(),
        ));
    }
    for (rule, n) in &v.coverage.rules {
        out.push(notification(
            "note",
            "hk.coverage.skipped",
            format!(
                "{} {} skipped: {}.",
                Count(*n),
                Count(*n).plural("file", "files"),
                rule.label()
            ),
            Vec::new(),
        ));
    }
    let clean = |path: &str| escape::machine_text(path, MACHINE.path_chars);
    if let Some(text) = ignored::statement(ledger, clean) {
        out.push(notification(
            "note",
            "hk.coverage.ignored",
            text,
            Vec::new(),
        ));
    }
    let mut not_analysed: BTreeMap<&str, u64> = BTreeMap::new();
    for row in &ledger.files {
        if let FileStatus::NotAnalysed { what } = &row.status {
            *not_analysed.entry(what.as_str()).or_default() += 1;
        }
    }
    for (what, n) in not_analysed {
        out.push(notification(
            "note",
            "hk.coverage.not-analysed",
            format!(
                "{} {} present but not analysed in this version: {what}.",
                Count(n),
                Count(n).plural("file", "files")
            ),
            Vec::new(),
        ));
    }
    for layer in ledger.layers.iter().filter(|l| l.state != "ran") {
        out.push(notification(
            layer_level(&layer.name),
            "hk.coverage.layer",
            layer_text(layer),
            Vec::new(),
        ));
    }
    if let Some(s) = &v.coverage.unmodelled {
        out.push(notification(
            "warning",
            "hk.coverage.unmodelled-framework",
            s.clone(),
            Vec::new(),
        ));
    }
    for call in ledger.unmodelled_calls.iter().take(MAX_UNMODELLED) {
        out.push(notification(
            "note",
            "hk.coverage.unmodelled-call",
            format!(
                "Library call {} received tainted data in {} {} and has no model.",
                call.callee,
                Count(call.tainted_calls),
                Count(call.tainted_calls).plural("call", "calls")
            ),
            Vec::new(),
        ));
    }
    for note in notes {
        out.push(notification(
            "note",
            "hk.report.note",
            view::note_text(note),
            Vec::new(),
        ));
    }
    out
}

pub(crate) fn write(
    input: &ReportInput<'_>,
    routes: Option<&RoutesInput<'_>>,
    threads: usize,
    out: &mut dyn Write,
) -> Result<Written, ReportError> {
    let v = View::new(input)?;
    let opts = v.options();
    let meta = &input.meta;

    let mut included: Vec<(&Finding, bool)> = Vec::new();
    // Code scanning needs a location on every result; a finding without one is reported as a
    // notification instead, never dropped.
    let mut unlocated: Vec<&Finding> = Vec::new();
    for f in &v.findings {
        let in_show = opts.show.contains(&f.tier);
        let fail = in_show && view::is_verdict_tier(f.tier);
        if !(in_show || opts.sarif_include.contains(&f.tier)) {
            continue;
        }
        if f.location.path.is_empty() {
            unlocated.push(f);
        } else {
            included.push((f, fail));
        }
    }
    let mut notes = Vec::new();
    let total_included = included.len();
    if total_included > opts.max_results {
        included.truncate(opts.max_results);
        notes.push(RenderNote::ResultsCapped {
            listed: Count::of_len(included.len()),
            total: Count::of_len(total_included),
        });
    }
    if v.withheld > 0 {
        notes.push(RenderNote::WithheldLockedTier {
            count: Count(v.withheld),
        });
    }

    let mut aggs: BTreeMap<&str, RuleAgg<'_>> = BTreeMap::new();
    for (f, fail) in &included {
        let cwes: &[u32] = if f.cwe.is_empty() {
            f.class.cwe()
        } else {
            &f.cwe
        };
        let agg = aggs.entry(f.rule_id.as_str()).or_insert_with(|| RuleAgg {
            class: f.class,
            severity: f.severity,
            cwe: BTreeSet::new(),
            fix_note: f.fix_note.as_str(),
            fail: false,
        });
        agg.severity = agg.severity.min(f.severity);
        agg.fail |= *fail;
        agg.cwe.extend(cwes.iter().copied().take(16));
    }
    let rule_index: BTreeMap<&str, usize> = aggs.keys().enumerate().map(|(i, k)| (*k, i)).collect();
    let rules: Vec<Value> = aggs.iter().map(|(id, agg)| rule(id, agg)).collect();
    let result_at = |i: usize| -> Result<Value, serde_json::Error> {
        let Some((f, fail)) = included.get(i) else {
            return Ok(Value::Null);
        };
        let idx = rule_index.get(f.rule_id.as_str()).copied().unwrap_or(0);
        Ok(result(f, *fail, idx, input))
    };

    let mut by_tier = Map::new();
    let mut not_in_sarif = Map::new();
    for tier in view::SECTION_ORDER {
        let n = v.count(tier);
        if n == 0 {
            continue;
        }
        by_tier.insert(view::tier_id(tier).into(), to_value(Count(n)));
        let in_sarif = included.iter().filter(|(f, _)| f.tier == tier).count();
        let missing = n.saturating_sub(Count::of_len(in_sarif).0);
        if missing > 0 {
            not_in_sarif.insert(view::tier_id(tier).into(), to_value(Count(missing)));
        }
    }
    let ledger = input.ledger;
    let t = &ledger.totals;
    let candidates_by_tier: Map<String, Value> = ledger
        .candidates
        .by_tier
        .iter()
        .filter(|(tier, _)| view::printable(*tier))
        .map(|(tier, n)| (view::tier_id(*tier).to_string(), to_value(Count(*n))))
        .collect();
    let mut run_props = json!({
        "hk.scan_id": meta.scan_id,
        "hk.engine_version": meta.engine_version,
        "hk.spec_hash": meta.spec_hash,
        "hk.configuration": meta.configuration,
        "hk.mode": mode_id(meta.mode),
        "hk.derivation": meta.derivation.as_str(),
        "hk.occurrence_scheme": meta.occurrence_scheme,
        "hk.root": escape::root_display_name(&meta.root_name, MACHINE.inline_chars),
        "hk.started_at": meta.started_at,
        "hk.finished_at": meta.finished_at,
        "hk.wall_time": Measurement::millis(meta.wall_ms),
        "hk.precision": Precision::current().to_string(),
        "hk.coverage": {
            "universe": Count(t.universe),
            "analysed": Count(t.analysed),
            "partial": Count(t.partial),
            "crashed": Count(t.crashed),
            "capped": Count(t.capped),
            "skipped": Count(t.skipped),
            "not_analysed": Count(t.not_analysed),
            "skipped_dir_files": Count(t.skipped_dir_files),
        },
        "hk.coverage_line": v.coverage.line(),
        "hk.call_sites": {
            "strict": Count(ledger.call_sites.strict),
            "wide": Count(ledger.call_sites.wide),
            "weak": Count(ledger.call_sites.weak),
            "unknown": Count(ledger.call_sites.unknown),
        },
        "hk.candidates": {
            "total": Count(ledger.candidates.total),
            "by_tier": candidates_by_tier,
        },
        "hk.findings": {
            "printable": Count::of_len(v.findings.len()),
            "results": Count::of_len(included.len()),
            "by_tier": by_tier,
            "not_in_sarif_by_tier": not_in_sarif,
            "withheld_locked_tier": Count(v.withheld),
        },
        "hk.results_capped": total_included > opts.max_results,
    });
    if v.findings.is_empty() && v.withheld == 0 {
        let message = if v.outside > 0 {
            v.outside_message()
        } else {
            v.coverage
                .zero_message(&meta.engine_version, &v.spec_short(), &meta.configuration)
        };
        run_props["hk.zero_finding_message"] = Value::String(failures::before(
            unmodelled::in_message(message, ledger),
            ledger,
        ));
    }
    if let Some(unmodelled) = unmodelled::value(ledger) {
        run_props["hk.unmodelled_frameworks"] = unmodelled;
    }
    if !ledger.languages.is_empty() {
        run_props["hk.languages"] = Value::Array(
            ledger
                .languages
                .iter()
                .map(|l| {
                    json!({
                        "language": l.language,
                        "band": l.band.as_str(),
                        "files": Count(l.files),
                    })
                })
                .collect(),
        );
    }
    if let Some(scope) = v.diff() {
        run_props["hk.diff"] = diff_property(scope, Count::of_len(v.findings.len()).0, v.outside);
    }
    if let Some(routes) = routes {
        let mut inventory = routes::value(routes, &meta.scan_id, &SARIF_ROUTE_LIMITS);
        failures::mark_inventory(&mut inventory, ledger);
        run_props["hk.routes"] = inventory;
    }

    let mut invocation = json!({
        "executionSuccessful": v.failures().is_empty(),
        "toolExecutionNotifications": notifications(&v, &notes, &unlocated),
    });
    if is_utc_timestamp(&meta.started_at) {
        invocation["startTimeUtc"] = Value::String(meta.started_at.clone());
    }
    if is_utc_timestamp(&meta.finished_at) {
        invocation["endTimeUtc"] = Value::String(meta.finished_at.clone());
    }

    let version = meta.engine_version.as_str();
    let doc = json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "HunterKai",
                    "version": version,
                    "semanticVersion": version,
                    "informationUri": env!("CARGO_PKG_REPOSITORY"),
                    "rules": rules,
                }
            },
            "invocations": [invocation],
            "columnKind": "unicodeCodePoints",
            // Written one by one, below.
            "results": Value::Null,
            "properties": run_props,
        }],
    });
    let items = Items {
        at: &[Step::Key("runs"), Step::Index(0), Step::Key("results")],
        len: included.len(),
        item: &result_at,
    };
    machine::write(out, doc, &items, threads)?;
    Ok(Written {
        notes,
        listed: included.len() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_coarser_layer_row_is_a_note_and_a_cut_one_a_warning() {
        assert_eq!(layer_level("coarser:arguments:max_element_visits"), "note");
        assert_eq!(layer_level("coarser:binding"), "note");
        for name in [
            "taint",
            "binding:max_paths_per_value",
            "classes:max_descendants",
            "closures:max_forwarded_parameters",
            "named-modules:coarser",
        ] {
            assert_eq!(layer_level(name), "warning", "{name}");
        }
    }

    #[test]
    fn an_assumption_row_is_a_note_that_says_what_was_assumed() {
        let row = |name: &str, work: u64| LayerRow {
            name: name.to_string(),
            state: "capped".to_string(),
            wall_ms: 0,
            work,
        };
        let assumed = "taint:assumed-base-url-prefix";
        assert_eq!(layer_level(assumed), "note");
        assert_eq!(
            layer_text(&row(assumed, 1)),
            "Assumption taint:assumed-base-url-prefix: for 1 sink value, a value the analysis \
             cannot read was assumed to be a base URL, so the text after it keeps the tainted \
             part out of the host. Nothing was left out."
        );
        assert!(layer_text(&row(assumed, 3)).contains("for 3 sink values, "));
        assert_eq!(
            layer_text(&row("binding:max_paths_per_value", 2)),
            "Analysis layer binding:max_paths_per_value: capped."
        );
    }

    #[test]
    fn rule_names_are_identifiers() {
        assert_eq!(rule_name("py.sql-injection"), "PySqlInjection");
        assert_eq!(rule_name("js.tls.verify_off"), "JsTlsVerifyOff");
        assert_eq!(rule_name("..."), "Rule");
    }

    #[test]
    fn timestamps() {
        assert!(is_utc_timestamp("2026-11-11T10:00:00Z"));
        assert!(is_utc_timestamp("2026-11-11T10:00:00.123Z"));
        assert!(!is_utc_timestamp("2026-11-11 10:00:00Z"));
        assert!(!is_utc_timestamp("2026-11-11T10:00:00+01:00"));
        assert!(!is_utc_timestamp("2026-11-11T10:00:00.Z"));
        assert!(!is_utc_timestamp("yesterday"));
        assert!(!is_utc_timestamp(""));
    }
}
