//! Terminal output.
//!
//! The default screen lists misuse findings first, then Validated, then candidates, at most
//! [`crate::ReportOptions::rule_limit`] entries of one rule. Candidates that start at the same
//! source line are one entry. Candidates are labelled "candidate, not yet judged" (or,
//! once a model judged one and the engine did not raise it, "candidate, judged, not raised").
//! The candidates' heading is followed by what the engine does not check about them
//! ([`crate::CHECKS_NOT_EVALUATED`]); a report that only counts candidates prints it too.
//! Each heading is followed by one line on what its tier means, and a finding repeats its tier only
//! when it has a reason of its own. Rule packs, spec atoms and call edges are not printed:
//! `explain` with its details has them. Tiers that are not shown are counts. One coverage line
//! closes the report, after a line naming the source files and folders that ignore rules left
//! out. A diff scan says what it was compared with under the heading, and each
//! listed finding says why it was selected. Repository text is escaped with
//! [`escape::term_inline`] and [`escape::term_block`] whether or not colour is on, so the only
//! escape sequences in the output are the styling this module adds.

use std::fmt::Write as _;

use hunterkai_core::{Severity, Tier};

use crate::diff;
use crate::escape::{self, TERMINAL};
use crate::numbers::{Count, Measurement, Precision};
use crate::view::{self, Entry, Listing, Section, View};
use crate::{CHECKS_NOT_EVALUATED, Rendered, ReportError, ReportInput, ignored, mode_id};

/// Indentation of a finding's detail lines.
const INDENT: &str = "           ";

/// ANSI styling, or none.
struct Style {
    color: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }

    fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }

    fn severity(&self, sev: Severity) -> String {
        let code = match sev {
            Severity::Critical => "1;31",
            Severity::High => "31",
            Severity::Medium => "33",
            Severity::Low => "36",
            Severity::Info => "2",
        };
        self.paint(code, &format!("[{}]", view::severity_id(sev)))
    }
}

fn path(p: &str) -> String {
    if p.is_empty() {
        "(unknown file)".to_string()
    } else {
        escape::term_inline(p, TERMINAL.path_chars)
    }
}

pub(crate) fn edge_id(e: hunterkai_core::EdgeTier) -> &'static str {
    match e {
        hunterkai_core::EdgeTier::Strict => "strict",
        hunterkai_core::EdgeTier::Wide => "wide",
        hunterkai_core::EdgeTier::Weak => "weak",
        hunterkai_core::EdgeTier::Unknown => "unknown",
    }
}

/// The other candidates of an entry, one line for each rule.
fn write_same_source(out: &mut String, entry: &Entry<'_>) {
    let Some(source) = &entry.finding.source else {
        return;
    };
    for same in &entry.others {
        let mut names: Vec<String> = same
            .named
            .iter()
            .map(|f| {
                format!(
                    "{} at {}",
                    escape::term_inline(&f.id, 32),
                    view::place(&path(&f.location.path), &f.location)
                )
            })
            .collect();
        if same.unnamed().0 > 0 {
            names.push(format!("and {} more", same.unnamed()));
        }
        let _ = writeln!(
            out,
            "{INDENT}also from {}, {} ({}): {}",
            view::place(&path(&source.path), source),
            same.class.title(),
            Count(same.total),
            names.join(", ")
        );
    }
}

fn write_finding(
    out: &mut String,
    entry: &Entry<'_>,
    st: &Style,
    change: Option<&str>,
    objection: Option<&crate::Objection>,
    tier_reason: Option<&str>,
) {
    let f = entry.finding;
    let _ = writeln!(
        out,
        "  {}  {} {}",
        st.bold(&escape::term_inline(&f.id, 32)),
        st.severity(f.severity),
        escape::term_inline(&f.title, TERMINAL.message_chars)
    );
    let sink = view::place(&path(&f.location.path), &f.location);
    let mut place = sink.clone();
    if let Some(sym) = f.location.symbol.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(
            place,
            "  in {}",
            escape::term_inline(sym, TERMINAL.inline_chars)
        );
    }
    if let Some(source) = &f.source {
        let start = view::place(&path(&source.path), source);
        let others = crate::other_places(f).map(|n| format!(" and at {n}"));
        if start != sink {
            let _ = write!(
                place,
                ", data enters at {start}{}",
                others.unwrap_or_default()
            );
        } else if let Some(others) = others {
            let _ = write!(place, ", data enters here{others}");
        }
    }
    let _ = writeln!(out, "{INDENT}{place}");
    if let Some(snippet) = view::printable_snippet(f, &f.location) {
        let block = escape::term_block(snippet, TERMINAL.snippet_chars, TERMINAL.snippet_lines);
        for line in block.lines() {
            let _ = writeln!(out, "{INDENT}{}", st.dim(&format!("│ {line}")));
        }
    }
    if let Some(masked) = view::masked_secret(f, |s| escape::term_inline(s, TERMINAL.inline_chars))
    {
        let _ = writeln!(out, "{INDENT}masked value: {masked}");
    } else if view::is_secret_finding(f) {
        let _ = writeln!(out, "{INDENT}{}", view::SECRET_SNIPPET);
    }
    if let Some(reason) = tier_reason {
        let _ = writeln!(
            out,
            "{INDENT}tier: {} ({})",
            view::finding_tier_label(f),
            escape::term_inline(reason, TERMINAL.inline_chars)
        );
    }
    if let Some(condition) = view::undecided_condition(f) {
        let _ = writeln!(
            out,
            "{INDENT}condition: {}",
            escape::term_inline(condition, TERMINAL.message_chars)
        );
    }
    if let Some(checks) = view::address_checks(f) {
        let _ = writeln!(
            out,
            "{INDENT}check: {}",
            escape::term_inline(checks, TERMINAL.message_chars)
        );
    }
    if let Some(o) = objection {
        let place = o
            .location
            .as_ref()
            .map(|loc| view::place(&path(&loc.path), loc));
        let sentence =
            view::objection_sentence(o, place, |s| escape::term_inline(s, TERMINAL.inline_chars));
        let _ = writeln!(out, "{INDENT}objection: {sentence}");
    }
    if let Some(note) = view::disposition_note(f) {
        let _ = writeln!(out, "{INDENT}disposition: {note}");
    }
    if let Some(change) = change {
        let _ = writeln!(out, "{INDENT}change: {change}");
    }
    write_same_source(out, entry);
    let _ = writeln!(
        out,
        "{INDENT}fix: {}",
        view::fix_line(f, |s| escape::term_inline(s, TERMINAL.inline_chars))
    );
}

pub(crate) fn render(input: &ReportInput<'_>, color: bool) -> Result<Rendered, ReportError> {
    let v = View::new(input)?;
    let st = Style { color };
    let meta = &input.meta;
    let engine = escape::term_inline(&meta.engine_version, 64);
    let mut out = String::new();

    let _ = writeln!(
        out,
        "{} · {} · scan {} · {} · {}",
        st.bold(&format!("HunterKai {engine}")),
        escape::root_display_name(&meta.root_name, TERMINAL.inline_chars),
        escape::term_inline(&meta.scan_id, 64),
        mode_id(meta.mode),
        Measurement::millis(meta.wall_ms)
    );

    if let Some(scope) = v.diff() {
        let esc = |s: &str| escape::term_inline(s, TERMINAL.inline_chars);
        out.push('\n');
        let listed = Count::of_len(v.findings.len()).0;
        let message = |s: &str| escape::term_inline(s, TERMINAL.message_chars);
        let _ = writeln!(out, "{}", scope.statement(listed, esc, message));
        for line in [
            scope.skipped_statement(path),
            scope.unread_workflows_statement(path),
            scope.base_results_statement(esc),
        ]
        .into_iter()
        .flatten()
        {
            let _ = writeln!(out, "{line}");
        }
    }

    if v.findings.is_empty() && v.withheld == 0 {
        // No coverage line follows here, so the sentence stands before the message.
        if let Some(s) = &v.coverage.unmodelled {
            let _ = writeln!(out, "\n{}", escape::term_inline(s, TERMINAL.message_chars));
        }
        out.push('\n');
        let root = escape::root_display_name(&meta.root_name, TERMINAL.inline_chars);
        let _ = writeln!(out, "{}", v.nothing_listed(&root, path));
        if let Some(s) = ignored::statement(input.ledger, path) {
            let _ = writeln!(out, "{s}");
        }
        return Ok(Rendered {
            output: out,
            notes: Vec::new(),
            listed: 0,
            next_step: None,
        });
    }

    let Listing {
        sections,
        notes,
        hint,
    } = v.listing();
    let listed: u64 = sections.iter().map(Section::named).sum();
    for section in &sections {
        let heading = format!(
            "{} ({})",
            v.section_heading(section.tier),
            section.numbers()
        );
        out.push('\n');
        let _ = writeln!(out, "{}", st.bold(&heading));
        let _ = writeln!(out, "  {}", section.tier.meaning());
        if section.tier == Tier::Candidate {
            let _ = writeln!(out, "  {CHECKS_NOT_EVALUATED}");
        }
        for entry in &section.entries {
            let f = entry.finding;
            let change = v.diff().zip(v.selection(f)).map(|(scope, s)| {
                diff::finding_phrase(scope, s, |l| view::place(&path(&l.path), l))
            });
            let objection = view::objection_of(input.objections, f);
            // The heading says what the tier means, so a finding repeats it only when there is
            // more to say: why it stands where it does, or which of the candidates were judged.
            let tier_line = f.blocking_cause.is_some()
                || (section.tier == Tier::Candidate && v.judged_candidates > 0);
            write_finding(
                &mut out,
                entry,
                &st,
                change.as_deref(),
                objection,
                tier_line.then(|| view::tier_reason(f, meta)),
            );
        }
        let clean = |s: &str| escape::term_inline(s, TERMINAL.inline_chars);
        if let Some(rest) = section.rest_line(&hint, clean) {
            let _ = writeln!(out, "  {rest}");
        }
    }
    if sections.is_empty() {
        out.push('\n');
        let _ = writeln!(out, "Nothing to list in the shown tiers.");
    }

    // The scan id makes the command work from any folder.
    let next_step = view::first_listed(&sections).map(|f| {
        format!(
            "Next: hunterkai explain {} --scan {}",
            escape::term_inline(&f.id, 32),
            escape::term_inline(&meta.scan_id, 64)
        )
    });

    let hidden = v.not_listed();
    if !hidden.is_empty() {
        let parts: Vec<String> = hidden.iter().map(|(t, _)| v.count_phrase(*t)).collect();
        out.push('\n');
        let _ = writeln!(out, "Not listed: {}.{hint}", parts.join(", "));
        if hidden.iter().any(|(t, _)| *t == Tier::Candidate) {
            let _ = writeln!(out, "{CHECKS_NOT_EVALUATED}");
        }
    }
    if let Some(s) = v.held_rules_line() {
        if hidden.is_empty() {
            out.push('\n');
        }
        let _ = writeln!(out, "{}", escape::term_inline(&s, TERMINAL.message_chars));
    }
    let printed = view::printed_notes(&notes);
    if !printed.is_empty() {
        out.push('\n');
        for note in &printed {
            let _ = writeln!(out, "{}", st.dim(&format!("Note: {note}")));
        }
    }

    out.push('\n');
    if let Some(s) = &v.coverage.unmodelled {
        let _ = writeln!(out, "{}", escape::term_inline(s, TERMINAL.message_chars));
    }
    if let Some(s) = ignored::statement(input.ledger, path) {
        let _ = writeln!(out, "{s}");
    }
    let _ = writeln!(out, "Coverage: {}.", v.coverage.line());
    for failed in v.failures() {
        let _ = writeln!(out, "{failed}");
    }
    // The way through a list with false alarms stands beside the warning.
    let way = if sections.is_empty() {
        ""
    } else {
        " Let your coding agent check each finding first: `hunterkai handover`"
    };
    let _ = writeln!(
        out,
        "Precision: {}, so expect false alarms.{way}",
        Precision::current()
    );
    Ok(Rendered {
        output: out,
        notes,
        listed,
        next_step,
    })
}
