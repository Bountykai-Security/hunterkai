//! Markdown for pull-request comments.
//!
//! Layout: a summary line, the scan facts (with what a diff scan was compared with), the listed
//! findings (each with its evidence chain, tier reason, fix note and, in a diff scan, why it was
//! selected), then what ignore rules left out, the coverage line and one coverage statement per
//! class.
//! The candidates' heading is followed by what the engine does not check about them
//! ([`crate::CHECKS_NOT_EVALUATED`]); a comment that only counts candidates prints it after the
//! findings.
//! Repository values are code spans or fenced blocks ([`escape::md_code_span`],
//! [`escape::md_fence`]); prose goes through [`escape::md_text`]; table cells through
//! [`escape::md_table_cell`]. The listing stops before the comment grows past
//! [`MARKDOWN_BUDGET`] bytes, with a note; the findings it does not reach are counted by rule.

use std::fmt::Write as _;

use hunterkai_core::record::{Finding, Location, StepKind, WitnessStep};
use hunterkai_core::{ClaimType, FileKind, Tier};

use crate::diff;
use crate::escape::{self, Breaks, MARKDOWN};
use crate::numbers::{Count, CweId, Measurement, Precision};
use crate::view::{self, Entry, Listing, Section, View};
use crate::{
    CHECKS_NOT_EVALUATED, RenderNote, Rendered, ReportError, ReportInput, ScanMeta, ignored,
    mode_id, step_text,
};

/// Size budget for the listed findings, below GitHub's 65,536-character comment limit.
pub const MARKDOWN_BUDGET: usize = 56_000;

/// Witness steps shown before the middle of a long chain is elided.
const MAX_STEPS: usize = 30;

fn code(s: &str) -> String {
    escape::md_code_span(s, MARKDOWN.inline_chars, false)
}

/// `path:line` as a code span.
fn place(loc: &Location) -> String {
    if loc.path.is_empty() {
        return "(unknown file)".to_string();
    }
    let p = escape::sanitize(&loc.path, Breaks::Escape, MARKDOWN.path_chars, 1);
    escape::md_code_span(&view::place(&p, loc), usize::MAX, false)
}

fn fence_lang(path: &str) -> &'static str {
    FileKind::from_path(path)
        .lang()
        .map_or("", hunterkai_core::Lang::as_str)
}

fn step_label(kind: StepKind) -> &'static str {
    match kind {
        StepKind::Source => "Source",
        StepKind::Param => "Parameter",
        StepKind::Argument => "Argument",
        StepKind::Return => "Return",
        StepKind::Assign => "Assignment",
        StepKind::Field => "Field",
        StepKind::Concat => "String building",
        StepKind::Call => "Call",
        StepKind::Propagate => "Propagation",
        StepKind::Sink => "Sink",
    }
}

fn write_step(out: &mut String, n: usize, f: &Finding, step: &WitnessStep) {
    let _ = write!(
        out,
        "**{}. {}** at {}",
        Count::of_len(n),
        step_label(step.kind),
        place(&step.location)
    );
    if let Some(sym) = step.location.symbol.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, " in {}", code(sym));
    }
    let text = step_text(step);
    if !text.is_empty() {
        let _ = write!(out, ": {}", escape::md_text(&text, MARKDOWN.message_chars));
    }
    if let (StepKind::Source, Some(others)) = (step.kind, crate::other_places(f)) {
        let _ = write!(out, ", and at {others}");
    }
    out.push_str("\n\n");
    if let Some(snippet) = view::printable_snippet(f, &step.location) {
        out.push_str(&escape::md_fence(
            snippet,
            fence_lang(&step.location.path),
            MARKDOWN.snippet_chars,
            MARKDOWN.snippet_lines,
        ));
        out.push('\n');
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
            .map(|f| format!("{} at {}", escape::md_text(&f.id, 32), place(&f.location)))
            .collect();
        if same.unnamed().0 > 0 {
            names.push(format!("and {} more", same.unnamed()));
        }
        let _ = writeln!(
            out,
            "- **Also from** {}, {} ({}): {}",
            place(source),
            escape::md_text(same.class.title(), MARKDOWN.inline_chars),
            Count(same.total),
            names.join(", ")
        );
    }
}

fn finding_block(
    entry: &Entry<'_>,
    change: Option<&str>,
    objection: Option<&crate::Objection>,
    meta: &ScanMeta,
) -> String {
    let f = entry.finding;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "#### {} · {}\n",
        escape::md_text(&f.id, 32),
        escape::md_text(&f.title, MARKDOWN.message_chars)
    );
    let mut where_ = place(&f.location);
    if let Some(sym) = f.location.symbol.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(where_, " in {}", code(sym));
    }
    let _ = writeln!(out, "- **Where:** {where_}");
    let mut facts = format!(
        "- **Severity:** {} · **Rule:** {}",
        view::severity_id(f.severity),
        code(&f.rule_id)
    );
    if !f.cwe.is_empty() {
        let cwes: Vec<String> = f
            .cwe
            .iter()
            .take(8)
            .map(|c| CweId(*c).to_string())
            .collect();
        let _ = write!(facts, " · **CWE:** {}", cwes.join(", "));
    }
    let _ = writeln!(out, "{facts}");
    let _ = writeln!(
        out,
        "- **Tier:** {} ({})",
        view::finding_tier_label(f),
        escape::md_text(view::tier_reason(f, meta), MARKDOWN.inline_chars)
    );
    if let Some(o) = objection {
        let place = o.location.as_ref().map(place);
        // The place is a code span already; every other string is escaped as prose.
        let sentence =
            view::objection_sentence(o, place, |s| escape::md_text(s, MARKDOWN.inline_chars));
        let _ = writeln!(out, "- **Objection:** {sentence}");
    }
    if let Some(note) = view::disposition_note(f) {
        let _ = writeln!(out, "- **Disposition:** {note}");
    }
    // The message of a flow names the spec atom of its sink; its title and its evidence chain say
    // the rest.
    if !f.message.is_empty() && f.claim_type != ClaimType::Flow {
        let _ = writeln!(
            out,
            "- **Details:** {}",
            escape::md_text(&f.message, MARKDOWN.message_chars)
        );
    }
    if let Some(masked) = view::masked_secret(f, |s| {
        escape::sanitize(s, Breaks::Escape, MARKDOWN.inline_chars, 1)
    }) {
        let _ = writeln!(
            out,
            "- **Masked value:** {}",
            escape::md_code_span(&masked, usize::MAX, false)
        );
    }
    if let Some(change) = change {
        // Engine text, with the places as code spans.
        let _ = writeln!(out, "- **Change:** {change}");
    }
    write_same_source(&mut out, entry);
    let _ = writeln!(
        out,
        "- **Fix:** {}",
        escape::md_text(&view::fix_line(f, str::to_string), MARKDOWN.inline_chars)
    );
    out.push('\n');

    if f.witness.is_empty() {
        if let Some(snippet) = view::printable_snippet(f, &f.location) {
            out.push_str(&escape::md_fence(
                snippet,
                fence_lang(&f.location.path),
                MARKDOWN.snippet_chars,
                MARKDOWN.snippet_lines,
            ));
            out.push('\n');
        }
        return out;
    }

    let steps = Count::of_len(f.witness.len());
    let _ = writeln!(
        out,
        "<details>\n<summary>Evidence chain: {steps} {}, source first</summary>\n",
        steps.plural("step", "steps")
    );
    let n = f.witness.len();
    for (i, step) in f.witness.iter().enumerate() {
        if n > MAX_STEPS && i == MAX_STEPS / 2 {
            // "At least": the record itself holds only the ends of a very long chain.
            let hidden = Count::of_len(n - MAX_STEPS);
            let _ = writeln!(out, "… at least {hidden} more steps not shown …\n");
        }
        if n > MAX_STEPS && i >= MAX_STEPS / 2 && i < n - MAX_STEPS / 2 {
            continue;
        }
        write_step(&mut out, i + 1, f, step);
    }
    out.push_str("</details>\n\n");
    out
}

/// The heading of a section and what its tier means.
fn section_start(v: &View<'_>, section: &Section<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "### {} ({})\n",
        v.section_heading(section.tier),
        section.numbers()
    );
    let _ = writeln!(
        out,
        "{}\n",
        escape::md_text(section.tier.meaning(), usize::MAX)
    );
    if section.tier == Tier::Candidate {
        let _ = writeln!(
            out,
            "{}\n",
            escape::md_text(CHECKS_NOT_EVALUATED, usize::MAX)
        );
    }
    out
}

/// The counts of the findings a section does not name, or nothing when it names them all.
fn section_rest(section: &Section<'_>, hint: &str) -> String {
    section
        .rest_line(hint, str::to_string)
        .map(|rest| format!("{}\n\n", escape::md_text(&rest, usize::MAX)))
        .unwrap_or_default()
}

pub(crate) fn render(input: &ReportInput<'_>) -> Result<Rendered, ReportError> {
    let v = View::new(input)?;
    let meta = &input.meta;
    let mut out = String::new();
    out.push_str("## HunterKai report\n\n");

    let Listing {
        mut sections,
        mut notes,
        hint,
    } = v.listing();
    let hidden = v.not_listed();

    // Summary line.
    if v.findings.is_empty() && v.withheld == 0 {
        let msg = v.nothing_listed(
            &escape::root_display_name(&meta.root_name, MARKDOWN.inline_chars),
            |p| escape::sanitize(p, Breaks::Escape, MARKDOWN.path_chars, 1),
        );
        let _ = writeln!(out, "{}\n", escape::md_text(&msg, usize::MAX));
    } else {
        let shown: Vec<String> = sections.iter().map(|s| v.count_phrase(s.tier)).collect();
        let mut summary = if shown.is_empty() {
            "Nothing to list in the shown tiers.".to_string()
        } else {
            format!("{}.", shown.join(", "))
        };
        if !hidden.is_empty() {
            let parts: Vec<String> = hidden.iter().map(|(t, _)| v.count_phrase(*t)).collect();
            let _ = write!(summary, " Not listed: {}.{hint}", parts.join(", "));
        }
        let _ = write!(summary, " Precision: {}.", Precision::current());
        let _ = writeln!(
            out,
            "**Summary:** {}\n",
            escape::md_text(&summary, usize::MAX)
        );
    }
    if let Some(s) = v.held_rules_line() {
        let _ = writeln!(out, "{}\n", escape::md_text(&s, MARKDOWN.message_chars));
    }

    let _ = writeln!(
        out,
        "Repository {} · scan {} · engine {} · spec pack {} · configuration {} · mode {} · wall time {}\n",
        code(&escape::root_display_name(
            &meta.root_name,
            MARKDOWN.inline_chars
        )),
        code(&meta.scan_id),
        code(&meta.engine_version),
        code(&v.spec_short()),
        code(&meta.configuration),
        mode_id(meta.mode),
        Measurement::millis(meta.wall_ms)
    );
    if let Some(scope) = v.diff() {
        let plain = |s: &str| escape::sanitize(s, Breaks::Escape, MARKDOWN.inline_chars, 1);
        let message = |s: &str| escape::sanitize(s, Breaks::Escape, MARKDOWN.message_chars, 1);
        let listed = Count::of_len(v.findings.len()).0;
        let _ = writeln!(
            out,
            "**Diff scan.** {}\n",
            escape::md_text(&scope.statement(listed, plain, message), usize::MAX)
        );
        for line in [
            scope.skipped_statement(plain),
            scope.unread_workflows_statement(plain),
            scope.base_results_statement(plain),
        ]
        .into_iter()
        .flatten()
        {
            let _ = writeln!(out, "{}\n", escape::md_text(&line, usize::MAX));
        }
    }

    // Findings. A section starts with how many of its findings it lists, which is known once its
    // blocks are written; what does not fit is counted like everything else that is not listed.
    let hint_when_full = if hint.is_empty() {
        String::new()
    } else {
        // The option would not make this report longer.
        format!(" In a text report,{hint}")
    };
    // Every section keeps room for its heading and its counts, whatever the ones before it list.
    let least: Vec<usize> = sections
        .iter()
        .map(|s| {
            let counted = s.only_counted();
            section_start(&v, &counted).len() + section_rest(&counted, &hint_when_full).len()
        })
        .collect();
    let mut reserved: usize = least.iter().sum();
    let mut over_budget = false;
    for (section, least) in sections.iter_mut().zip(least) {
        let mut blocks = String::new();
        let mut fitting = 0;
        for entry in &section.entries {
            if over_budget {
                break;
            }
            let f = entry.finding;
            let change = v
                .diff()
                .zip(v.selection(f))
                .map(|(scope, s)| diff::finding_phrase(scope, s, place));
            let objection = view::objection_of(input.objections, f);
            // Escaped here already, so that the budget counts what the report holds.
            let block = finding_block(entry, change.as_deref(), objection, meta);
            let block = escape::without_runner_commands(block);
            if out.len() + reserved + blocks.len() + block.len() > MARKDOWN_BUDGET {
                over_budget = true;
                break;
            }
            blocks.push_str(&block);
            fitting += 1;
        }
        section.keep(fitting);
        out.push_str(&section_start(&v, section));
        out.push_str(&blocks);
        out.push_str(&section_rest(
            section,
            if over_budget { &hint_when_full } else { &hint },
        ));
        reserved -= least;
    }
    if v.count(Tier::Candidate) > 0 && !sections.iter().any(|s| s.tier == Tier::Candidate) {
        let _ = writeln!(
            out,
            "{}\n",
            escape::md_text(CHECKS_NOT_EVALUATED, usize::MAX)
        );
    }
    let written: u64 = sections.iter().map(Section::named).sum();
    if over_budget {
        // The size is why the report lists so few, whatever else would have limited it.
        notes.retain(|n| {
            !matches!(
                n,
                RenderNote::ListingLimited { .. } | RenderNote::ResultsCapped { .. }
            )
        });
        notes.push(RenderNote::SizeLimited {
            listed: Count(written),
            total: Count(sections.iter().map(|s| s.total).sum()),
        });
    }
    // A comment is read away from the scan it reports, so it names the finding by the id that a
    // scan of the same code gives again.
    let next_step = view::first_listed(&sections).map(|f| {
        format!(
            "**Next:** scan this code with `hunterkai scan .`, then read what is wrong and how \
                 to fix it with {}.",
            code(&format!("hunterkai explain {}", f.occurrence_id))
        )
    });
    for note in view::printed_notes(&notes) {
        let _ = writeln!(out, "> **Note:** {}\n", escape::md_text(&note, usize::MAX));
    }

    // Coverage.
    out.push_str("---\n\n");
    if let Some(s) = &v.coverage.unmodelled {
        let _ = writeln!(
            out,
            "**Not followed:** {}\n",
            escape::md_text(s, MARKDOWN.message_chars)
        );
    }
    let plain = |s: &str| escape::sanitize(s, Breaks::Escape, MARKDOWN.inline_chars, 1);
    if let Some(s) = ignored::statement(input.ledger, plain) {
        let _ = writeln!(out, "{}\n", escape::md_text(&s, usize::MAX));
    }
    let _ = writeln!(
        out,
        "**Coverage:** {}.\n",
        escape::md_text(&v.coverage.line(), usize::MAX)
    );
    // A report without findings says what failed in its first sentences.
    if !(v.findings.is_empty() && v.withheld == 0) {
        for failed in v.failures() {
            let _ = writeln!(out, "{}\n", escape::md_text(failed, usize::MAX));
        }
    }
    if v.findings.is_empty() && !v.coverage.layers.is_empty() {
        let layers: Vec<String> = v
            .coverage
            .layers
            .iter()
            .map(|(name, state)| format!("{name} {state}"))
            .collect();
        let calls = Count(v.coverage.unresolved_calls);
        let _ = writeln!(
            out,
            "**Layers:** {}. {calls} {} not resolved.\n",
            escape::md_text(&layers.join(", "), usize::MAX),
            calls.plural("call was", "calls were")
        );
    }
    if !input.ledger.classes.is_empty() {
        out.push_str("**Coverage by class**\n\n");
        out.push_str("| Class | State | What is modelled |\n| --- | --- | --- |\n");
        for row in &input.ledger.classes {
            let _ = writeln!(
                out,
                "| {} | {} | {} |",
                escape::md_table_cell(row.class.title(), MARKDOWN.inline_chars),
                escape::md_table_cell(&row.state, MARKDOWN.inline_chars),
                escape::md_table_cell(&row.statement, MARKDOWN.message_chars)
            );
        }
        out.push('\n');
    }
    let _ = writeln!(
        out,
        "<sub>Precision: {}. HunterKai does not find every bug, and an empty report does not \
         mean the code is secure.</sub>",
        Precision::current()
    );
    Ok(Rendered {
        output: out,
        notes,
        listed: written,
        next_step,
    })
}
