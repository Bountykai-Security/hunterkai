//! JSON: every printable record (every tier except the word-locked one), the coverage ledger and
//! the scan metadata. A diff scan lists its selected records only, and carries its scope under
//! `diff` (what it compared, the counts, and why each listed record was selected). When the scan
//! found web frameworks without a model, `summary.unmodelled_frameworks` names them. When a stage
//! of the scan failed, `summary.failures` says so, one sentence for each ([`crate::failures`]):
//! findings may be missing. Given the scan's route inventory, the report carries it under
//! `route_inventory` ([`crate::routes`]).
//!
//! A record a judge objected to carries `dispute`: the mechanism the model named, where the cited
//! node is when the engine located it, the engine's reason, and whether the engine certified the
//! objection (`view::dispute_value`). Records without a judgement are unchanged.
//!
//! Records are the engine's own shape, with three changes that keep the output safe to print:
//! `precision` is always "unmeasured" (a record cannot prove a certificate applies), snippets of
//! secret findings are replaced by a fixed notice, and every string goes through
//! [`escape::machine_text`] (unsafe characters become visible escapes, snippets are capped).

use std::io::Write;

use hunterkai_core::SCHEMA_VERSION;
use hunterkai_core::record::{Finding, Location};
use serde_json::{Map, Value, json};

use crate::diff::DiffScope;
use crate::escape::{self, MACHINE};
use crate::machine::{self, Items, Step};
use crate::numbers::{Count, Measurement, Precision, UNMEASURED};
use crate::routes::{self, JSON_ROUTE_LIMITS, RoutesInput};
use crate::view::{self, View};
use crate::{RenderNote, ReportError, ReportInput, Written, failures, mode_id, unmodelled};

fn clean_location(loc: &mut Location, secret: bool) {
    if secret {
        if loc.snippet.is_some() {
            loc.snippet = Some(view::SECRET_SNIPPET.to_string());
        }
    } else if let Some(s) = loc.snippet.as_mut() {
        *s = escape::machine_text(s, MACHINE.snippet_chars);
    }
}

/// The record as printed.
fn record(f: &Finding) -> Result<Value, serde_json::Error> {
    let secret = view::is_secret_finding(f);
    let mut r = f.clone();
    r.precision = UNMEASURED.to_string();
    clean_location(&mut r.location, secret);
    if let Some(src) = r.source.as_mut() {
        clean_location(src, secret);
    }
    for step in &mut r.witness {
        clean_location(&mut step.location, secret);
    }
    serde_json::to_value(&r)
}

/// The diff scope as printed: user and engine text escaped, the selection in occurrence-id order.
pub(crate) fn diff_value(scope: &DiffScope) -> Result<Value, serde_json::Error> {
    let mut s = scope.clone();
    s.base = s
        .base
        .map(|b| escape::machine_text(&b, MACHINE.inline_chars));
    s.reason = s
        .reason
        .map(|r| escape::machine_text(&r, MACHINE.message_chars));
    s.base_results.reason = s
        .base_results
        .reason
        .map(|r| escape::machine_text(&r, MACHINE.message_chars));
    serde_json::to_value(&s)
}

pub(crate) fn write(
    input: &ReportInput<'_>,
    routes: Option<&RoutesInput<'_>>,
    threads: usize,
    out: &mut dyn Write,
) -> Result<Written, ReportError> {
    let v = View::new(input)?;
    let meta = &input.meta;
    let max = v.options().max_results;
    let mut notes = Vec::new();
    if v.findings.len() > max {
        notes.push(RenderNote::ResultsCapped {
            listed: Count::of_len(max),
            total: Count::of_len(v.findings.len()),
        });
    }
    if v.withheld > 0 {
        notes.push(RenderNote::WithheldLockedTier {
            count: Count(v.withheld),
        });
    }
    let listed: Vec<&Finding> = v.findings.iter().copied().take(max).collect();
    let objections = input.objections;
    let record_at = |i: usize| -> Result<Value, serde_json::Error> {
        let Some(f) = listed.get(i) else {
            return Ok(Value::Null);
        };
        let mut r = record(f)?;
        // A finding a judge objected to carries the objection, certified or disputed.
        if let Some(o) = view::objection_of(objections, f) {
            r["dispute"] = view::dispute_value(o);
        }
        Ok(r)
    };

    let mut ledger = input.ledger.clone();
    ledger
        .candidates
        .by_tier
        .retain(|(t, _)| view::printable(*t));

    let mut by_tier = Map::new();
    for tier in view::SECTION_ORDER {
        let n = v.count(tier);
        if n > 0 {
            by_tier.insert(view::tier_id(tier).into(), serde_json::to_value(Count(n))?);
        }
    }
    let mut summary = json!({
        "printable": Count::of_len(v.findings.len()),
        "listed": Count::of_len(listed.len()),
        "withheld_locked_tier": Count(v.withheld),
        "by_tier": by_tier,
        "precision": Precision::current().to_string(),
        "coverage_line": v.coverage.line(),
    });
    if v.findings.is_empty() && v.withheld == 0 {
        let message = if v.outside > 0 {
            v.outside_message()
        } else {
            v.coverage
                .zero_message(&meta.engine_version, &v.spec_short(), &meta.configuration)
        };
        summary["zero_finding_message"] = Value::String(failures::before(
            unmodelled::in_message(message, input.ledger),
            input.ledger,
        ));
    }
    let failed = v.failures();
    if !failed.is_empty() {
        summary["failures"] = json!(failed);
    }
    if let Some(unmodelled) = unmodelled::value(input.ledger) {
        summary["unmodelled_frameworks"] = unmodelled;
    }
    if let Some(scope) = v.diff() {
        let esc = |s: &str| escape::machine_text(s, MACHINE.inline_chars);
        summary["outside_diff"] = serde_json::to_value(Count(v.outside))?;
        summary["diff_statement"] = Value::String(scope.statement(
            Count::of_len(v.findings.len()).0,
            esc,
            |s| escape::machine_text(s, MACHINE.message_chars),
        ));
        if let Some(line) = scope.skipped_statement(esc) {
            summary["skipped_changes_statement"] = Value::String(line);
        }
    }
    let mut doc = json!({
        "kind": "hunterkai-report",
        "schema": SCHEMA_VERSION,
        "meta": {
            "scan_id": meta.scan_id,
            "engine_version": meta.engine_version,
            "spec_hash": meta.spec_hash,
            "configuration": meta.configuration,
            "mode": mode_id(meta.mode),
            "derivation": meta.derivation.as_str(),
            "occurrence_scheme": meta.occurrence_scheme,
            "root": escape::root_display_name(&meta.root_name, MACHINE.inline_chars),
            "started_at": meta.started_at,
            "finished_at": meta.finished_at,
            "wall_time": Measurement::millis(meta.wall_ms),
        },
        "summary": summary,
        // Written one by one, below.
        "findings": Value::Null,
        "ledger": serde_json::to_value(&ledger)?,
        "notes": notes.iter().map(view::note_text).collect::<Vec<_>>(),
    });
    if let Some(scope) = v.diff() {
        doc["diff"] = diff_value(scope)?;
    }
    if let Some(routes) = routes {
        let mut inventory = routes::value(routes, &meta.scan_id, &JSON_ROUTE_LIMITS);
        failures::mark_inventory(&mut inventory, input.ledger);
        doc["route_inventory"] = inventory;
    }
    let items = Items {
        at: &[Step::Key("findings")],
        len: listed.len(),
        item: &record_at,
    };
    machine::write(out, doc, &items, threads)?;
    Ok(Written {
        notes,
        listed: listed.len() as u64,
    })
}
