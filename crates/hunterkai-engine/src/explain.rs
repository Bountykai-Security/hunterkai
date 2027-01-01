//! Plain-text explanations: one finding (`explain`) and a scan's coverage (`coverage`).
//!
//! Both are engine-rendered plain text: lines separated by `\n`, no terminal escape sequences,
//! and every repository string (path, symbol, snippet, guard description) passed through
//! [`hunterkai_report::escape::term_inline`], which makes control, bidirectional and invisible
//! characters visible and caps lengths. Snippets of secret findings are never shown.
//!
//! An explanation says what is wrong and how to fix it with the text of the finding's fix note
//! ([`hunterkai_report::fix_notes`]), which is the engine's own. The engine's facts (rule packs,
//! spec atoms, call edges, the region analysed, the record's ids) are printed only on request.

use std::fmt::Write as _;

use hunterkai_core::ledger::{CoverageLedger, FileRow, FileStatus};
use hunterkai_core::record::{Finding, Location};
use hunterkai_core::{ClaimType, Disposition, EdgeTier, VulnClass};
use hunterkai_report::escape::term_inline;
use hunterkai_report::{CHECKS_NOT_EVALUATED, fix_notes, other_places, step_text};

use crate::evidence::FlowEvidence;
use crate::records::{MAX_LISTED_CHECKS, MAX_WITNESS_STEPS};

/// Characters of one repository value in an explanation.
const VALUE_CHARS: usize = 200;
/// Characters of the note of one step, which may name a condition with a check of the code.
const NOTE_CHARS: usize = 600;

/// Characters of the engine's own message about a finding. It is a few sentences long and may quote
/// repository names, each of them capped where it was written.
const MESSAGE_CHARS: usize = 4_000;

/// Files listed by name per state in the coverage text.
const LISTED_FILES: usize = 20;

/// Characters shown of a sentence the engine wrote.
const SENTENCE_CHARS: usize = 1_000;

// The search finds no more places than the reports say it counts.
const _: () = assert!(hunterkai_report::MAX_OTHER_PLACES == hunterkai_flow::MAX_ALT);

fn esc(s: &str) -> String {
    term_inline(s, VALUE_CHARS)
}

fn place(loc: &Location) -> String {
    let mut s = esc(&loc.path);
    if loc.span.start_line > 0 {
        let _ = write!(s, ":{}", loc.span.start_line);
    }
    if let Some(sym) = loc.symbol.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(s, " in {}", esc(sym));
    }
    s
}

fn is_secret(f: &Finding) -> bool {
    f.secret.is_some() || f.class == VulnClass::HardcodedSecret
}

fn edge_name(e: EdgeTier) -> &'static str {
    match e {
        EdgeTier::Strict => "strict",
        EdgeTier::Wide => "wide",
        EdgeTier::Weak => "weak",
        EdgeTier::Unknown => "unknown",
    }
}

fn disposition_name(d: Disposition) -> &'static str {
    match d {
        Disposition::Open => "open",
        Disposition::RefutedWithEngineCertificate => "refuted with an engine certificate",
        Disposition::HumanDismissed => "dismissed by a person",
        Disposition::Baselined => "accepted in the baseline",
    }
}

/// A finding's tier as users read it ([`hunterkai_core::Tier::label_with`]): a candidate a model
/// judged without confirming it is never "not yet judged". "Confirmed" never renders in this
/// version.
fn tier_text(f: &Finding) -> &'static str {
    if f.tier.renderable() {
        f.tier.label_with(f.blocking_cause)
    } else {
        "withheld"
    }
}

/// What an explanation holds besides its default text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExplainOptions<'a> {
    /// The rest of the fix note too: the code examples, and when the finding does not apply.
    pub full: bool,
    /// The engine's own facts too: the rule, the spec atoms, the call edges, the region analysed
    /// and the ids of the record.
    pub details: bool,
    /// What the scan kept about the path of a flow besides the record: which sanitizers near it
    /// concern the finding, and where they are.
    pub evidence: Option<&'a FlowEvidence>,
    /// The rules of the scan held for the findings that pass through several functions alone
    /// ([`hunterkai_report::ScanMeta::held_through_functions`]).
    pub held_through_functions: &'a [String],
}

/// A titled part of an explanation, after a blank line. `text` is indented; it is engine text or
/// was escaped by the caller.
fn part(out: &mut String, title: &str, text: &str) {
    let _ = writeln!(out, "\n{title}");
    for line in text.lines() {
        if line.trim().is_empty() {
            out.push('\n');
        } else {
            let _ = writeln!(out, "  {}", line.trim_end());
        }
    }
}

/// Escaped record strings as a list, or "none".
fn list(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_string()
    } else {
        items.iter().map(|s| esc(s)).collect::<Vec<_>>().join("; ")
    }
}

/// The sanitizers near the path of a flow that protect against its class, by the function the
/// code calls. The record names the spec atom of every sanitizer there: also one that protects
/// against another class, and the dangerous call itself. Without the scan's evidence nothing says
/// which they are, so all are listed.
fn sanitizers_near(f: &Finding, evidence: Option<&FlowEvidence>) -> String {
    let Some(found) = evidence.and_then(|e| e.class_sanitizers.as_ref()) else {
        return list(&f.sanitizers_on_chop);
    };
    let mut named: Vec<String> = found
        .calls
        .iter()
        .map(|c| format!("{} at {}", esc(&c.callee), place(&c.location)))
        .collect();
    if found.omitted > 0 {
        named.push(format!("and {} more", found.omitted));
    }
    if named.is_empty() {
        "none".to_string()
    } else {
        named.join("; ")
    }
}

/// The path of a flow, source first, and what the engine saw and did not evaluate on it.
fn evidence(f: &Finding, kept: Option<&FlowEvidence>) -> String {
    let mut out = String::new();
    if f.witness.is_empty()
        && let Some(src) = &f.source
    {
        let _ = writeln!(out, "The data enters at {}.", place(src));
    }
    for (i, s) in f.witness.iter().enumerate() {
        let _ = write!(out, "{}. {}", i + 1, place(&s.location));
        let text = step_text(s);
        if !text.is_empty() {
            let _ = write!(out, ": {}", term_inline(&text, NOTE_CHARS));
        }
        if let Some(code) = s.location.snippet.as_deref().filter(|_| !is_secret(f)) {
            let _ = write!(out, "  `{}`", esc(code));
        }
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    // A record holds the ends of a long path and the first of many checks. It does not say in a
    // field how many there were, but the message printed with the details does.
    if f.witness.len() >= MAX_WITNESS_STEPS {
        let half = MAX_WITNESS_STEPS / 2;
        let _ = writeln!(
            out,
            "Of a longer path only the first {half} and the last {half} steps are listed."
        );
    }
    if f.guards_on_chop.len() >= MAX_LISTED_CHECKS {
        let _ = writeln!(out, "At most {MAX_LISTED_CHECKS} checks are listed.");
    }
    if !f.region_complete {
        let _ = writeln!(out, "Part of this path was not fully analysed.");
    }
    if let Some(places) = other_places(f) {
        let _ = writeln!(out, "Data from {places} reaches the same call.");
    }
    let _ = writeln!(
        out,
        "sanitizers for this problem near the path: {}",
        sanitizers_near(f, kept)
    );
    let _ = writeln!(out, "checks found on the path: {}", list(&f.guards_on_chop));
    let _ = writeln!(out, "{CHECKS_NOT_EVALUATED}");
    out
}

/// The engine's own facts about a finding.
fn details(f: &Finding) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "class: {}", f.class.id());
    if f.claim_type == ClaimType::Flow {
        let _ = writeln!(out, "{}", term_inline(&f.message, MESSAGE_CHARS));
        for (i, s) in f.witness.iter().enumerate() {
            let _ = writeln!(
                out,
                "step {}: {}, edge {}",
                i + 1,
                term_inline(&s.note, NOTE_CHARS),
                edge_name(s.edge)
            );
        }
        if let Some(e) = f.edge_tier {
            let _ = writeln!(out, "weakest call edge: {}", edge_name(e));
        }
        let _ = writeln!(
            out,
            "region: {}",
            if f.region_complete {
                "every node of the chop was fully analysed"
            } else {
                "part of the chop was not fully analysed"
            }
        );
    }
    let atoms: Vec<String> = f
        .atoms
        .iter()
        .map(|a| {
            format!(
                "{} ({}, {})",
                esc(&a.id),
                serde_name(&a.role),
                serde_name(&a.origin)
            )
        })
        .collect();
    if !atoms.is_empty() {
        let _ = writeln!(out, "spec atoms: {}", atoms.join(", "));
    }
    if !f.sanitizers_on_chop.is_empty() {
        let _ = writeln!(
            out,
            "sanitizer atoms on the chop, for any class: {}",
            list(&f.sanitizers_on_chop)
        );
    }
    let _ = writeln!(out, "disposition: {}", disposition_name(f.disposition));
    let _ = writeln!(out, "fix note: {}", esc(&f.fix_note));
    let _ = writeln!(out, "occurrence id: {}", esc(&f.occurrence_id));
    let _ = writeln!(out, "precision: {}", hunterkai_core::UNMEASURED);
    out
}

/// The explanation of one finding: where it is, what is wrong, the evidence and how to fix it. A
/// flow always says which checks the engine does not evaluate, also when no check was recorded
/// for it. `notes` are engine-written notes the scan recorded for the finding.
pub fn explain(f: &Finding, notes: &[String], options: ExplainOptions) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}  {}", esc(&f.id), esc(&f.title));
    let _ = write!(out, "  tier: {}", tier_text(f));
    if let Some(reason) = hunterkai_report::blocking_reason(f, options.held_through_functions) {
        let _ = write!(out, " ({reason})");
    }
    out.push('\n');
    if f.tier.renderable() {
        let _ = writeln!(out, "  {}", f.tier.meaning());
    }
    let cwe: Vec<String> = f.cwe.iter().map(|c| format!("CWE-{c}")).collect();
    let _ = writeln!(
        out,
        "  severity: {}  rule: {}{}{}",
        severity_name(f.severity),
        esc(&f.rule_id),
        if cwe.is_empty() { "" } else { "  " },
        cwe.join(", ")
    );
    let _ = writeln!(out, "  at: {}", place(&f.location));
    if let Some(m) = &f.secret {
        let hash: String = m
            .hash
            .chars()
            .filter(char::is_ascii_hexdigit)
            .take(8)
            .collect();
        let _ = writeln!(
            out,
            "  secret (masked): {}…({} chars, #{hash})",
            esc(&m.prefix),
            m.length
        );
    } else if let Some(snippet) = f.location.snippet.as_deref().filter(|_| !is_secret(f)) {
        let _ = writeln!(out, "  code: {}", esc(snippet));
    }
    if f.disposition != Disposition::Open {
        let _ = writeln!(out, "  not open: {}", disposition_name(f.disposition));
    }
    for note in notes {
        let _ = writeln!(out, "  note: {}", term_inline(note, MESSAGE_CHARS));
    }

    // The message of a flow names the spec atom of its sink, so it is one of the details; the note
    // says what is wrong with every flow of the kind.
    let note = fix_notes::find(&f.fix_note);
    let mut wrong: Vec<String> = Vec::new();
    if (f.claim_type != ClaimType::Flow || note.is_none()) && !f.message.is_empty() {
        wrong.push(term_inline(&f.message, MESSAGE_CHARS));
    }
    wrong.extend(note.and_then(|n| n.wrong()).map(str::to_string));
    if !wrong.is_empty() {
        part(&mut out, "What is wrong", &wrong.join("\n\n"));
    }
    if f.claim_type == ClaimType::Flow {
        part(
            &mut out,
            "The path of the data (evidence chain, source first)",
            &evidence(f, options.evidence),
        );
    }
    if let Some(note) = note {
        if let Some(fix) = note.fix() {
            part(
                &mut out,
                "How to fix it",
                &format!("{}.\n\n{fix}", note.title()),
            );
        }
        if options.full {
            for (title, text) in note.more() {
                part(&mut out, title, text);
            }
        }
    }
    if options.details {
        part(&mut out, "Engine details", &details(f));
    }
    out
}

/// The serialized name of a unit enum value (`param-source`, `builtin`).
fn serde_name<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn severity_name(s: hunterkai_core::Severity) -> &'static str {
    match s {
        hunterkai_core::Severity::Critical => "critical",
        hunterkai_core::Severity::High => "high",
        hunterkai_core::Severity::Medium => "medium",
        hunterkai_core::Severity::Low => "low",
        hunterkai_core::Severity::Info => "info",
    }
}

/// The coverage summary of a ledger, at most `max_chars` characters, with what failed in the scan
/// first. Returns the text and whether it was cut.
pub fn coverage_text(ledger: &CoverageLedger, max_chars: usize) -> (String, bool) {
    let mut out = String::new();
    for failed in hunterkai_report::scan_failures(ledger) {
        let _ = writeln!(out, "{failed}");
    }
    let _ = writeln!(
        out,
        "Coverage: {}.",
        hunterkai_report::coverage_line(ledger)
    );
    let t = &ledger.totals;
    let _ = writeln!(
        out,
        "Files: {} in the universe; {} analysed, {} partially, {} crashed, {} capped, {} skipped, \
         {} present but not analysed, {} in skipped directories.",
        t.universe,
        t.analysed,
        t.partial,
        t.crashed,
        t.capped,
        t.skipped,
        t.not_analysed,
        t.skipped_dir_files
    );
    let mut list_state = |name: &str, pick: &dyn Fn(&FileRow) -> Option<String>| {
        let rows: Vec<(String, String)> = ledger
            .files
            .iter()
            .filter_map(|f| pick(f).map(|d| (f.path.clone(), d)))
            .collect();
        if rows.is_empty() {
            return;
        }
        let _ = writeln!(out, "{name} ({}):", rows.len());
        for (path, detail) in rows.iter().take(LISTED_FILES) {
            let _ = writeln!(out, "  {} ({})", esc(path), esc(detail));
        }
        if rows.len() > LISTED_FILES {
            let _ = writeln!(out, "  and {} more", rows.len() - LISTED_FILES);
        }
    };
    list_state("Crashed", &|f| match &f.status {
        FileStatus::Crashed { detail } => Some(detail.clone()),
        _ => None,
    });
    list_state("Capped", &|f| match &f.status {
        FileStatus::Capped { stage, bound } => Some(format!("{stage}: {bound}")),
        _ => None,
    });
    list_state("Skipped source files", &|f| match f.status {
        FileStatus::Skipped { rule } if f.kind.is_code() => Some(rule.label().to_string()),
        _ => None,
    });
    list_state("Partially analysed", &|f| match &f.status {
        FileStatus::Partial { reason, ranges } => Some(match ranges.len() {
            0 => serde_name(reason),
            1 => format!("{}, 1 range", serde_name(reason)),
            n => format!("{}, {n} ranges", serde_name(reason)),
        }),
        _ => None,
    });
    if !ledger.skipped_dirs.is_empty() {
        let _ = writeln!(out, "Skipped directories ({}):", ledger.skipped_dirs.len());
        for d in ledger.skipped_dirs.iter().take(LISTED_FILES) {
            let files = if d.uncounted {
                "files not counted".to_string()
            } else {
                format!("{} files", d.files)
            };
            let _ = writeln!(out, "  {} ({}, {files})", esc(&d.path), d.rule.label());
        }
        if ledger.skipped_dirs.len() > LISTED_FILES {
            let _ = writeln!(
                out,
                "  and {} more",
                ledger.skipped_dirs.len() - LISTED_FILES
            );
        }
    }
    if !ledger.config.is_empty() {
        let _ = writeln!(
            out,
            "In-tree configuration ({} items):",
            ledger.config.len()
        );
        for c in ledger.config.iter().take(LISTED_FILES) {
            let _ = writeln!(out, "  {} ({})", esc(&c.path), esc(&c.state));
        }
        if ledger.config.len() > LISTED_FILES {
            let _ = writeln!(out, "  and {} more", ledger.config.len() - LISTED_FILES);
        }
    }
    let cs = &ledger.call_sites;
    let _ = writeln!(
        out,
        "Call sites: {} strict, {} wide, {} weak, {} unresolved.",
        cs.strict, cs.wide, cs.weak, cs.unknown
    );
    if !ledger.unmodelled_calls.is_empty() {
        let _ = writeln!(
            out,
            "Library calls without a model that received tainted data ({}):",
            ledger.unmodelled_calls.len()
        );
        for u in ledger.unmodelled_calls.iter().take(LISTED_FILES) {
            let _ = writeln!(
                out,
                "  {} ({}, {} call{})",
                esc(&u.callee),
                u.family.as_str(),
                u.tainted_calls,
                if u.tainted_calls == 1 { "" } else { "s" }
            );
        }
    }
    let modelled: Vec<String> = ledger
        .frameworks
        .iter()
        .filter(|f| f.modelled)
        .map(|f| format!("{} ({})", esc(&f.name), f.family.as_str()))
        .collect();
    if !modelled.is_empty() {
        let _ = writeln!(out, "Modelled libraries in use: {}.", modelled.join(", "));
    }
    if let Some(s) = hunterkai_report::unmodelled_frameworks_statement(ledger) {
        let _ = writeln!(out, "{}", term_inline(&s, SENTENCE_CHARS));
    }
    let enabled = ledger
        .classes
        .iter()
        .filter(|c| c.state == "enabled")
        .count();
    let held = ledger.classes.iter().filter(|c| c.state == "held").count();
    let _ = writeln!(
        out,
        "Kinds of finding: {enabled} checked, {held} checked but at most Plausible, so hidden by \
         default, {} not checked in this version.",
        ledger.classes.len().saturating_sub(enabled + held)
    );
    let layers: Vec<String> = ledger
        .layers
        .iter()
        .map(|l| format!("{} {}", esc(&l.name), esc(&l.state)))
        .collect();
    if !layers.is_empty() {
        let _ = writeln!(out, "Layers: {}.", layers.join(", "));
    }
    let _ = writeln!(
        out,
        "Candidates: {} in all. This coverage is not a guarantee: HunterKai does not find every \
         bug, and an empty report does not mean the code is secure.",
        ledger.candidates.total
    );
    let (text, cut) = crate::evidence::cut_chars(&out, max_chars);
    (text, cut)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::ledger::{FileRow, PartialReason};
    use hunterkai_core::record::{MaskedSecret, StepKind, WitnessStep};
    use hunterkai_core::{BlockingCause, ByteRange, FileKind, Severity, Span, Tier};

    fn finding() -> Finding {
        Finding {
            id: "HK-0001".into(),
            occurrence_id: "hk1-000000000000000000000001".into(),
            rule_id: "py.sql-injection".into(),
            class: VulnClass::SqlInjection,
            cwe: vec![89],
            severity: Severity::Critical,
            claim_type: ClaimType::Flow,
            tier: Tier::Plausible,
            blocking_cause: Some(BlockingCause::UnknownCallee),
            edge_tier: Some(EdgeTier::Unknown),
            title: "SQL injection: request data reaches a query".into(),
            message: "Data from remote input reaches the query text.".into(),
            location: Location {
                path: "app/\u{1b}[31mdb.py".into(),
                span: Span {
                    start_line: 31,
                    ..Span::default()
                },
                symbol: Some("app.db.find\u{202e}".into()),
                snippet: Some("cur.execute(q)".into()),
            },
            source: None,
            witness: vec![WitnessStep {
                kind: StepKind::Source,
                location: Location::default(),
                note: "source `py.flask.request.args`".into(),
                edge: EdgeTier::Strict,
            }],
            atoms: vec![],
            guards_on_chop: vec!["comparison in app.db.find".into()],
            sanitizers_on_chop: vec![],
            cone_signature: "cone1-x".into(),
            region_complete: false,
            path_condition: Default::default(),
            attempt: Default::default(),
            disposition: Disposition::Open,
            alt_witnesses: 0,
            other_sources: vec![],
            fix_note: "sql-parameterize".into(),
            precision: "unmeasured".into(),
            secret: None,
            scope: Default::default(),
        }
    }

    #[test]
    fn explanations_escape_repository_text_and_name_the_cause() {
        let text = explain(
            &finding(),
            &["a dismissal lapsed".into()],
            ExplainOptions::default(),
        );
        assert!(text.contains("tier: Plausible (passes through a call HunterKai could not"));
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\u{202e}'));
        assert!(text.contains("checks found on the path: comparison in app.db.find"));
        assert!(text.contains("note: a dismissal lapsed"));
        assert!(text.contains("Part of this path was not fully analysed."));
    }

    #[test]
    fn every_fix_note_explains_what_is_wrong_and_how_to_fix_it() {
        for note in fix_notes::all() {
            let mut f = finding();
            f.fix_note = note.id.into();
            let text = explain(&f, &[], ExplainOptions::default());
            let wrong = text.find("\nWhat is wrong\n").expect(note.id);
            let fix = text.find("\nHow to fix it\n").expect(note.id);
            assert!(wrong < fix, "{}", note.id);
            assert!(text[fix..].contains(note.title()), "{}", note.id);
            let full = ExplainOptions {
                full: true,
                ..ExplainOptions::default()
            };
            let full = explain(&f, &[], full);
            assert!(full.starts_with(&text), "{}", note.id);
            for (title, _) in note.more() {
                assert!(full.contains(&format!("\n{title}\n")), "{}", note.id);
                assert!(!text.contains(&format!("\n{title}\n")), "{}", note.id);
            }
        }
        let mut f = finding();
        f.fix_note = "no-such\u{1b}-note".into();
        let all = ExplainOptions {
            full: true,
            details: true,
            ..ExplainOptions::default()
        };
        let text = explain(&f, &[], all);
        assert!(!text.contains("How to fix it") && !text.contains('\u{1b}'));
        assert!(text.contains("Data from remote input reaches"), "{text}");
    }

    #[test]
    fn engine_words_are_printed_only_with_the_details() {
        let mut f = finding();
        f.message = "Data reaches sink atom `py.db.execute`.".into();
        f.witness.push(WitnessStep {
            kind: StepKind::Sink,
            location: Location::default(),
            note: "reaches an argument of sink `py.db.execute`".into(),
            edge: EdgeTier::Unknown,
        });
        let text = explain(&f, &[], ExplainOptions::default());
        for word in [
            "py.flask", "py.db", "atom", "chop", "edge", "region", "sink", "hk1-",
        ] {
            assert!(!text.contains(word), "{word}: {text}");
        }
        assert!(text.contains(": reaches the dangerous call (the call could not be resolved)"));
        let details = ExplainOptions {
            details: true,
            ..ExplainOptions::default()
        };
        let more = explain(&f, &[], details);
        assert!(more.starts_with(&text), "the details come last");
        for fact in [
            "Data reaches sink atom `py.db.execute`.",
            "step 1: source `py.flask.request.args`, edge strict",
            "step 2: reaches an argument of sink `py.db.execute`, edge unknown",
            "weakest call edge: unknown",
            "region: part of the chop was not fully analysed",
            "occurrence id: hk1-000000000000000000000001",
            "precision: unmeasured",
        ] {
            assert!(more.contains(fact), "{fact}: {more}");
        }
    }

    #[test]
    fn a_shortened_path_or_list_says_so() {
        let mut f = finding();
        let short = explain(&f, &[], ExplainOptions::default());
        assert!(!short.contains("are listed."), "{short}");
        let step = f.witness[0].clone();
        f.witness = vec![step; MAX_WITNESS_STEPS];
        f.guards_on_chop = (0..MAX_LISTED_CHECKS)
            .map(|i| format!("comparison in f{i}"))
            .collect();
        f.alt_witnesses = 2;
        let text = explain(&f, &[], ExplainOptions::default());
        for sentence in [
            "Of a longer path only the first 24 and the last 24 steps are listed.",
            "At most 32 checks are listed.",
            "Data from 2 other places reaches the same call.",
        ] {
            assert!(text.contains(sentence), "{sentence}: {text}");
        }
        // The search counts no further.
        f.alt_witnesses = 8;
        let text = explain(&f, &[], ExplainOptions::default());
        assert!(
            text.contains("Data from 8 or more other places reaches the same call."),
            "{text}"
        );
    }

    #[test]
    fn the_message_is_printed_whole_and_escaped() {
        let mut f = finding();
        f.claim_type = ClaimType::Misuse;
        f.message = format!(
            "{}\u{1b}[31m read it from a secret store.",
            "word ".repeat(200)
        );
        let text = explain(&f, &[], ExplainOptions::default());
        assert!(text.contains("\\x1b[31m read it from a secret store."));
        assert!(!text.contains("more characters]"));
    }

    #[test]
    fn a_flow_says_which_checks_are_not_evaluated_whether_or_not_one_was_recorded() {
        let mut f = finding();
        assert!(explain(&f, &[], ExplainOptions::default()).contains(CHECKS_NOT_EVALUATED));
        f.guards_on_chop.clear();
        f.tier = Tier::Candidate;
        f.blocking_cause = None;
        assert!(explain(&f, &[], ExplainOptions::default()).contains(CHECKS_NOT_EVALUATED));
        f.claim_type = ClaimType::Misuse;
        f.tier = Tier::MisusePresent;
        assert!(!explain(&f, &[], ExplainOptions::default()).contains(CHECKS_NOT_EVALUATED));
    }

    #[test]
    fn a_step_names_the_whole_check_its_flow_waits_on() {
        let mut f = finding();
        f.blocking_cause = Some(BlockingCause::UndecidedCondition);
        f.witness.push(WitnessStep {
            kind: StepKind::Sink,
            location: Location::default(),
            note: format!(
                "written to sink `py.demo.fetch`; it is reached only if the check \
                 is_known(url) (app/{}urls.py:52) lets a harmful value through, which HunterKai \
                 could not decide",
                "folder/".repeat(20)
            ),
            edge: EdgeTier::Strict,
        });
        let text = explain(&f, &[], ExplainOptions::default());
        assert!(
            text.contains(
                "urls.py:52) lets a harmful value through, which HunterKai could not decide"
            ),
            "{text}"
        );
    }

    #[test]
    fn secret_snippets_are_never_explained() {
        let mut f = finding();
        f.class = VulnClass::HardcodedSecret;
        f.claim_type = ClaimType::Misuse;
        f.location.snippet = Some("key = \"AKIA...\"".into());
        f.secret = Some(MaskedSecret::new("AKIAABCDEFGHIJKLMNOP"));
        let text = explain(&f, &[], ExplainOptions::default());
        assert!(!text.contains("AKIA..."));
        assert!(text.contains("secret (masked): AKIA…(20 chars, #"));
    }

    #[test]
    fn coverage_text_is_capped() {
        let mut ledger = CoverageLedger::default();
        for i in 0..200 {
            ledger.files.push(FileRow {
                path: format!("dir/file{i}.py"),
                kind: FileKind::from_path("a.py"),
                size: 1,
                hash: None,
                status: FileStatus::Partial {
                    reason: PartialReason::ParseErrors,
                    ranges: vec![],
                },
            });
        }
        ledger.recompute_totals();
        let (full, cut) = coverage_text(&ledger, 100_000);
        assert!(!cut);
        assert!(full.contains("Partially analysed (200):"));
        assert!(full.contains("and 180 more"));
        let (short, cut) = coverage_text(&ledger, 50);
        assert!(cut);
        assert_eq!(short.chars().count(), 50);
    }

    /// A file that is read in another way than its language does has no range that was left out.
    #[test]
    fn a_partial_file_counts_its_ranges_when_it_has_some() {
        let mut ledger = CoverageLedger::default();
        let range = |start| ByteRange {
            start,
            end: start + 1,
        };
        for (path, ranges) in [
            ("a.py", vec![]),
            ("b.py", vec![range(0)]),
            ("c.py", vec![range(0), range(4)]),
        ] {
            ledger.files.push(FileRow {
                path: path.into(),
                kind: FileKind::from_path(path),
                size: 9,
                hash: None,
                status: FileStatus::Partial {
                    reason: PartialReason::UnsupportedConstructs,
                    ranges,
                },
            });
        }
        ledger.recompute_totals();
        let (text, _) = coverage_text(&ledger, 100_000);
        assert!(
            text.contains(
                "Partially analysed (3):\n  a.py (unsupported-constructs)\n  \
                 b.py (unsupported-constructs, 1 range)\n  \
                 c.py (unsupported-constructs, 2 ranges)\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn skipped_source_files_are_named_with_the_reason() {
        use hunterkai_core::ledger::SkipRule;
        let mut ledger = CoverageLedger::default();
        for (path, rule) in [
            ("local.py", SkipRule::GitIgnored),
            ("notes.txt", SkipRule::GitIgnored),
            ("web/app.min.js", SkipRule::Minified),
        ] {
            ledger.files.push(FileRow {
                path: path.into(),
                kind: FileKind::from_path(path),
                size: 1,
                hash: None,
                status: FileStatus::Skipped { rule },
            });
        }
        ledger.recompute_totals();
        let (text, _) = coverage_text(&ledger, 100_000);
        assert!(
            text.contains(
                "Skipped source files (2):\n  local.py (ignored by .gitignore)\n  \
                 web/app.min.js (minified)\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn uncounted_directories_say_so_instead_of_a_count() {
        use hunterkai_core::ledger::{DirRow, SkipRule};
        let mut ledger = CoverageLedger {
            skipped_dirs: vec![
                DirRow {
                    path: "node_modules".into(),
                    rule: SkipRule::Vendored,
                    files: 0,
                    uncounted: true,
                },
                DirRow {
                    path: "vendor/lib".into(),
                    rule: SkipRule::Vendored,
                    files: 3,
                    uncounted: false,
                },
            ],
            ..CoverageLedger::default()
        };
        ledger.recompute_totals();
        let (text, _) = coverage_text(&ledger, 100_000);
        assert!(
            text.contains("node_modules (vendored or installed dependency, files not counted)"),
            "{text}"
        );
        assert!(text.contains("vendor/lib (vendored or installed dependency, 3 files)"));
        assert!(!text.contains("0 files"), "{text}");
    }
}
