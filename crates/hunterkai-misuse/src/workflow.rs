//! GitHub Actions workflow rules.
//!
//! The workflow is parsed with `serde_yaml_ng`, and the parsed structure alone decides every
//! finding: which triggers start the workflow, which steps run scripts, which expressions those
//! scripts interpolate and what the checkout action is told to fetch. The raw text is used only
//! afterwards, to point at the right line: one linear pass finds where each job and step starts
//! ([`Layout`]), and each finding's text is searched inside its own step.
//!
//! Which expressions are untrusted, which functions are safe, which actions check out code, which
//! versions of them refuse untrusted code and which conditions limit a job to trusted pull requests
//! are rule data (`rules/workflows.yaml`).

use std::cell::{Cell, LazyCell};
use std::collections::BTreeSet;
use std::ops::Range;

use hunterkai_core::BlockingCause;
use serde_yaml_ng::{Mapping, Value};

use crate::github_expressions::{self, ExpressionBounds};
use crate::lazy_regex::Regex;

mod refusal;

use refusal::{GoesOn, Used, Verdict};
pub(crate) use refusal::{Refusal, Version};

/// Largest workflow file checked.
pub(crate) const MAX_WORKFLOW_BYTES: usize = 2 * 1024 * 1024;
/// Most jobs, steps per job, steps per file and expressions per script examined.
const MAX_JOBS: usize = 1000;
const MAX_STEPS: usize = 1000;
const MAX_FILE_STEPS: usize = 20_000;
const MAX_EXPRESSIONS: usize = 500;

/// What a compiled workflow rule checks.
pub(crate) enum WorkflowCheck {
    /// An untrusted expression is interpolated into a script.
    ExpressionInScript {
        scripts: Vec<ScriptSink>,
        /// Functions whose result never carries their arguments' text.
        safe_functions: Vec<String>,
    },
    /// A privileged trigger checks out or fetches untrusted code.
    UntrustedCheckout {
        triggers: Vec<String>,
        checkout_uses: Regex,
        checkout_inputs: Vec<String>,
        head_refs: Vec<Regex>,
        run_checkouts: Vec<Regex>,
        /// Conditions, each matched against one whole required condition, that limit a job,
        /// step or checkout value to code from the base repository.
        trusted_guards: Vec<Regex>,
        /// What the checkout action refuses itself.
        refusal: Option<Box<Refusal>>,
    },
}

/// Where a step holds a script.
pub(crate) enum ScriptSink {
    /// A step key (`run`).
    Key(String),
    /// An input of an action step (`script` of a script-running action).
    ActionInput { uses: Regex, input: String },
}

/// An untrusted expression family.
pub(crate) struct UntrustedExpr {
    pub label: String,
    /// Matched against normalised context paths (`github.event.issue.title`).
    pub pattern: Regex,
    /// Triggers under which the value is attacker-controlled; empty means every trigger.
    pub triggers: Vec<String>,
    /// Conditions, matched against a whole required condition of a job or step `if:`, under
    /// which the value is not attacker-controlled. Empty: no condition makes it trusted.
    pub trusted_when: Vec<Regex>,
}

/// A workflow finding before snippets and masking.
#[derive(Debug)]
pub(crate) struct WorkflowHit {
    pub rule: usize,
    pub range: Range<usize>,
    pub job: String,
    /// Data-written detail for the message (an untrusted-expression label).
    pub detail: Option<String>,
    /// Why the finding is held at Plausible, and the sentence that says so.
    pub held: Option<(BlockingCause, String)>,
    /// The sentence that the message begins with when the finding is not held.
    pub remark: Option<String>,
}

/// The outcome of checking one workflow file.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    pub hits: Vec<WorkflowHit>,
    /// Rules that hit the per-file finding cap.
    pub capped_rules: Vec<usize>,
    /// Work bounds hit (engine-written).
    pub capped: Vec<String>,
    /// Why the file could not be checked at all (engine-written).
    pub unreadable: Option<String>,
}

/// One parsed workflow file.
struct Workflow<'a> {
    text: &'a str,
    root: Value,
    triggers: Option<BTreeSet<String>>,
    layout: Layout,
    /// The bounds readings of its expressions reached.
    bounds: Cell<ExpressionBounds>,
    /// A script held more expressions than are checked.
    expressions_cut: Cell<bool>,
}

/// Run every workflow rule over one file.
pub(crate) fn check(
    bytes: &[u8],
    rules: &[(usize, &WorkflowCheck)],
    untrusted: &[UntrustedExpr],
    max_hits: usize,
) -> Outcome {
    let mut outcome = Outcome::default();
    if bytes.len() > MAX_WORKFLOW_BYTES {
        outcome.capped.push(format!(
            "workflow file larger than {MAX_WORKFLOW_BYTES} bytes; workflow rules not applied"
        ));
        return outcome;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        outcome.unreadable = Some("workflow file is not valid UTF-8".into());
        return outcome;
    };
    // Some editors write a byte-order mark first. It is no part of the YAML, which the reader
    // refuses with it, but it counts in every position of the file.
    let content = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mark = text.len() - content.len();
    let text = content;
    let root = match serde_yaml_ng::from_str::<Value>(text) {
        Ok(v) => v,
        Err(_) => {
            outcome.unreadable = Some("workflow file is not valid YAML".into());
            return outcome;
        }
    };
    let wf = Workflow {
        text,
        triggers: triggers(&root),
        layout: Layout::scan(text),
        root,
        bounds: Cell::new(ExpressionBounds::default()),
        expressions_cut: Cell::new(false),
    };
    let (jobs, steps_capped) = jobs(&wf.root);
    if steps_capped {
        outcome.capped.push(format!(
            "more than {MAX_JOBS} jobs, {MAX_STEPS} steps in a job or {MAX_FILE_STEPS} steps in \
             the file; the rest were not checked"
        ));
    }
    for (rule, check) in rules {
        let mut hits = Vec::new();
        match check {
            WorkflowCheck::ExpressionInScript {
                scripts,
                safe_functions,
            } => expressions_in_scripts(
                &wf,
                &jobs,
                *rule,
                scripts,
                safe_functions,
                untrusted,
                &mut hits,
            ),
            WorkflowCheck::UntrustedCheckout {
                triggers,
                checkout_uses,
                checkout_inputs,
                head_refs,
                run_checkouts,
                trusted_guards,
                refusal,
            } => untrusted_checkout(
                &wf,
                &jobs,
                *rule,
                &CheckoutSpec {
                    triggers,
                    checkout_uses,
                    checkout_inputs,
                    head_refs,
                    run_checkouts,
                    trusted_guards,
                    refusal: refusal.as_deref(),
                },
                &mut hits,
            ),
        }
        if hits.len() > max_hits {
            hits.truncate(max_hits);
            outcome.capped_rules.push(*rule);
        }
        for hit in &mut hits {
            hit.range = hit.range.start + mark..hit.range.end + mark;
        }
        outcome.hits.extend(hits);
    }
    if wf.expressions_cut.get() {
        outcome.capped.push(format!(
            "a script with more than {MAX_EXPRESSIONS} expressions; the rest were not checked"
        ));
    }
    outcome.capped.extend(wf.bounds.get().rows());
    outcome
}

/// Run `read` with the file's expression bounds, keeping what it notes.
fn noting<T>(cell: &Cell<ExpressionBounds>, read: impl FnOnce(&mut ExpressionBounds) -> T) -> T {
    let mut bounds = cell.get();
    let out = read(&mut bounds);
    cell.set(bounds);
    out
}

/// The workflow's `on:`. YAML 1.1 readers turn that key into `true`; both spellings count.
fn on_block(root: &Value) -> Option<&Value> {
    let map = root.as_mapping()?;
    map.get("on").or_else(|| map.get(Value::Bool(true)))
}

/// The workflow's triggers (`on:` as a string, list or map). None when absent or unreadable.
fn triggers(root: &Value) -> Option<BTreeSet<String>> {
    let on = on_block(root)?;
    let mut out = BTreeSet::new();
    match on {
        Value::String(s) => {
            out.insert(s.clone());
        }
        Value::Sequence(items) => {
            for i in items {
                if let Some(s) = i.as_str() {
                    out.insert(s.to_string());
                }
            }
        }
        Value::Mapping(m) => {
            for k in m.keys() {
                if let Some(s) = k.as_str() {
                    out.insert(s.to_string());
                }
            }
        }
        _ => return None,
    }
    Some(out)
}

/// One job: its id, its mapping and its steps, in document order.
struct Job<'v> {
    index: usize,
    id: String,
    map: &'v Mapping,
    /// Every step position (None for a step that is not a mapping), so indexes line up with
    /// the text layout.
    steps: Vec<Option<&'v Mapping>>,
}

/// Jobs and their steps in document order, within the work bounds. The flag says whether a
/// bound cut something off.
fn jobs(root: &Value) -> (Vec<Job<'_>>, bool) {
    let Some(jobs) = root
        .as_mapping()
        .and_then(|m| m.get("jobs"))
        .and_then(Value::as_mapping)
    else {
        return (Vec::new(), false);
    };
    let mut capped = jobs.len() > MAX_JOBS;
    let mut total = 0usize;
    let mut out = Vec::new();
    for (index, (k, v)) in jobs.iter().take(MAX_JOBS).enumerate() {
        let (Some(id), Some(map)) = (scalar(k), v.as_mapping()) else {
            continue;
        };
        let all = map.get("steps").and_then(Value::as_sequence);
        let mut steps: Vec<Option<&Mapping>> = Vec::new();
        if let Some(all) = all {
            let room = MAX_STEPS.min(MAX_FILE_STEPS.saturating_sub(total));
            if all.len() > room {
                capped = true;
            }
            steps = all.iter().take(room).map(Value::as_mapping).collect();
            total += steps.len();
        }
        out.push(Job {
            index,
            id,
            map,
            steps,
        });
    }
    (out, capped)
}

/// A scalar as text (strings, numbers and booleans).
fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn get_str<'m>(m: &'m Mapping, key: &str) -> Option<&'m str> {
    m.get(key).and_then(Value::as_str)
}

// ---------------------------------------------------------------------------------------------
// Text layout

/// Where jobs and steps start in the raw text, found in one pass over block-style YAML. A job
/// or step the pass cannot place (flow style, unusual indentation) gets the nearest known
/// position, so a finding is never lost, only less precisely placed.
#[derive(Debug, Default)]
struct Layout {
    /// Per job, in document order: the job key's line start and its step starts.
    jobs: Vec<JobLayout>,
}

#[derive(Debug, Default)]
struct JobLayout {
    start: usize,
    end: usize,
    steps: Vec<usize>,
}

/// One line: byte offset, indentation, and the key it starts (after an optional `- `).
struct Line<'a> {
    start: usize,
    indent: usize,
    dash: bool,
    key: Option<&'a str>,
    blank: bool,
}

fn lines(text: &str) -> Vec<Line<'_>> {
    let mut out = Vec::new();
    let mut start = 0;
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let body = line.trim_start_matches(' ');
        let indent = line.len() - body.len();
        let blank = body.is_empty() || body.starts_with('#');
        let (dash, rest) = match body.strip_prefix('-') {
            Some(r) if r.is_empty() || r.starts_with(' ') => (true, r.trim_start_matches(' ')),
            _ => (false, body),
        };
        out.push(Line {
            start,
            indent,
            dash,
            key: line_key(rest),
            blank,
        });
        start += raw.len() + 1;
    }
    out
}

/// The mapping key a line starts with (`key:` or `"key":`), if any.
fn line_key(s: &str) -> Option<&str> {
    let (key, rest) = match s.chars().next()? {
        q @ ('"' | '\'') => {
            let close = s[1..].find(q)? + 1;
            (&s[1..close], &s[close + 1..])
        }
        _ => {
            let end = s.find(':')?;
            (s[..end].trim_end(), &s[end..])
        }
    };
    let after = rest.trim_start().strip_prefix(':')?;
    (!key.is_empty() && (after.is_empty() || after.starts_with([' ', '\t']))).then_some(key)
}

impl Layout {
    fn scan(text: &str) -> Layout {
        let lines = lines(text);
        let mut layout = Layout::default();
        let Some(jobs_at) = lines
            .iter()
            .position(|l| l.indent == 0 && !l.dash && l.key == Some("jobs"))
        else {
            return layout;
        };
        // Job keys sit at the indentation of the first entry under `jobs:`.
        let mut job_indent = None;
        let mut current: Option<(usize, usize)> = None; // (line index, start)
        let mut job_lines: Vec<(usize, usize)> = Vec::new();
        let mut end_line = lines.len();
        for (i, l) in lines.iter().enumerate().skip(jobs_at + 1) {
            if l.blank {
                continue;
            }
            if l.indent == 0 {
                end_line = i;
                break;
            }
            let ji = *job_indent.get_or_insert(l.indent);
            if l.indent == ji && !l.dash && l.key.is_some() {
                if let Some(c) = current.take() {
                    job_lines.push(c);
                }
                current = Some((i, l.start));
            }
        }
        if let Some(c) = current {
            job_lines.push(c);
        }
        let text_end = |line: usize| lines.get(line).map_or(text.len(), |l| l.start);
        for (n, &(line, start)) in job_lines.iter().enumerate() {
            let next = job_lines.get(n + 1).map_or(end_line, |&(l, _)| l);
            layout.jobs.push(JobLayout {
                start,
                end: text_end(next),
                steps: step_starts(&lines, line + 1, next),
            });
        }
        layout
    }

    /// The byte range of step `step` of job `job` (or of the whole job when the step cannot be
    /// placed, or of the whole text when the job cannot).
    fn step_range(
        &self,
        job: usize,
        step: usize,
        steps_in_job: usize,
        text_len: usize,
    ) -> Range<usize> {
        let Some(j) = self.jobs.get(job) else {
            return 0..text_len;
        };
        self.placed_step(job, step, steps_in_job)
            .unwrap_or(j.start..j.end)
    }

    /// The byte range of step `step` of job `job`, when the pass placed exactly this step.
    fn placed_step(&self, job: usize, step: usize, steps_in_job: usize) -> Option<Range<usize>> {
        let j = self.jobs.get(job)?;
        if j.steps.len() != steps_in_job {
            return None;
        }
        let start = *j.steps.get(step)?;
        Some(start..j.steps.get(step + 1).copied().unwrap_or(j.end))
    }
}

/// Starts of the items of the job's `steps:` sequence; the job's body is lines `from..to`.
fn step_starts(lines: &[Line<'_>], from: usize, to: usize) -> Vec<usize> {
    let body = lines.get(from..to.min(lines.len())).unwrap_or_default();
    // Job properties sit at the indentation of the job's first property.
    let Some(prop_indent) = body.iter().find(|l| !l.blank).map(|l| l.indent) else {
        return Vec::new();
    };
    let Some(steps_at) = body
        .iter()
        .position(|l| !l.blank && !l.dash && l.indent == prop_indent && l.key == Some("steps"))
    else {
        return Vec::new();
    };
    let mut item_indent = None;
    let mut out = Vec::new();
    for l in body.get(steps_at + 1..).unwrap_or_default() {
        if l.blank {
            continue;
        }
        if l.indent < prop_indent || (l.indent == prop_indent && !l.dash) {
            break;
        }
        let ii = *item_indent.get_or_insert(l.indent);
        if l.indent == ii && l.dash {
            out.push(l.start);
        } else if l.indent < ii {
            break;
        }
    }
    out
}

/// Forward search inside one step.
struct Cursor<'a> {
    text: &'a str,
    pos: usize,
    end: usize,
}

impl<'a> Cursor<'a> {
    fn new(text: &'a str, range: Range<usize>) -> Cursor<'a> {
        let end = range.end.min(text.len());
        Cursor {
            text,
            pos: range.start.min(end),
            end,
        }
    }

    /// Move to the next line that starts the key `key:`.
    fn seek_key(&mut self, key: &str) {
        let mut start = self.pos;
        while start < self.end {
            let line_end = self.text[start..self.end]
                .find('\n')
                .map_or(self.end, |e| start + e);
            let line = &self.text[start..line_end];
            let body = line.trim_start_matches(' ');
            let body = body
                .strip_prefix('-')
                .map_or(body, |r| r.trim_start_matches(' '));
            if line_key(body) == Some(key) {
                self.pos = start;
                return;
            }
            start = line_end + 1;
        }
    }

    /// A range for `needle` at or after the cursor (the cursor moves past it), or the rest of
    /// the cursor's line when it is not found verbatim (escaped or folded quoting).
    fn locate(&mut self, needle: &str) -> Range<usize> {
        if !needle.is_empty()
            && let Some(at) = self.text[self.pos..self.end].find(needle)
        {
            let at = self.pos + at;
            self.pos = at + needle.len();
            return at..self.pos;
        }
        let line_end = self.text[self.pos..self.end]
            .find('\n')
            .map_or(self.end, |e| self.pos + e);
        self.pos..line_end
    }
}

// ---------------------------------------------------------------------------------------------
// Checks

/// `${{ ... }}` occurrences of a script, in order: (full text, inner expression), at most
/// [`MAX_EXPRESSIONS`]; and whether more followed.
fn expressions(script: &str) -> (Vec<(&str, &str)>, bool) {
    let mut out = Vec::new();
    let mut base = 0;
    while let Some(open) = script[base..].find("${{") {
        let after = base + open + 3;
        let Some(close) = script[after..].find("}}") else {
            break;
        };
        if out.len() >= MAX_EXPRESSIONS {
            return (out, true);
        }
        out.push((
            &script[base + open..after + close + 2],
            &script[after..after + close],
        ));
        base = after + close + 2;
    }
    (out, false)
}

/// The untrusted family an expression's value can come from, if any.
fn untrusted_source<'u>(
    inner: &str,
    safe_functions: &[String],
    untrusted: &'u [UntrustedExpr],
    active: &dyn Fn(&UntrustedExpr) -> bool,
    bounds: &mut ExpressionBounds,
) -> Option<&'u UntrustedExpr> {
    let paths = match github_expressions::value_paths(inner, safe_functions, bounds) {
        Some(paths) => paths,
        None => github_expressions::path_like(inner, bounds),
    };
    paths.iter().find_map(|p| {
        untrusted
            .iter()
            .find(|u| u.pattern.is_match(p) && active(u))
    })
}

/// The conditions a job's or step's `if:` requires: the whole condition, or each operand of
/// its top-level `&&` chain (empty when there is no `if:` or it cannot be read).
fn required_conditions(m: &Mapping, bounds: &Cell<ExpressionBounds>) -> Vec<String> {
    m.get("if")
        .and_then(scalar)
        .and_then(|c| noting(bounds, |b| github_expressions::conjuncts(&c, b)))
        .unwrap_or_default()
}

/// Is `u` trusted under these required conditions: does one of them match one of its
/// `trusted_when` conditions as a whole?
fn trusted_under(u: &UntrustedExpr, conditions: &[String]) -> bool {
    !u.trusted_when.is_empty()
        && conditions
            .iter()
            .any(|c| u.trusted_when.iter().any(|r| r.is_match(c)))
}

fn expressions_in_scripts(
    wf: &Workflow<'_>,
    jobs: &[Job<'_>],
    rule: usize,
    scripts: &[ScriptSink],
    safe_functions: &[String],
    untrusted: &[UntrustedExpr],
    out: &mut Vec<WorkflowHit>,
) {
    // A reusable workflow runs under its caller's trigger, which could be any.
    let inherits = wf
        .triggers
        .as_ref()
        .is_none_or(|t| t.contains("workflow_call"));
    let triggered = |u: &UntrustedExpr| {
        inherits
            || u.triggers.is_empty()
            || wf
                .triggers
                .as_ref()
                .is_some_and(|t| u.triggers.iter().any(|x| t.contains(x)))
    };
    for job in jobs {
        let job_conditions = required_conditions(job.map, &wf.bounds);
        for (si, step) in job.steps.iter().enumerate() {
            let Some(step) = step else { continue };
            let step_conditions = required_conditions(step, &wf.bounds);
            let active = |u: &UntrustedExpr| {
                triggered(u)
                    && !trusted_under(u, &job_conditions)
                    && !trusted_under(u, &step_conditions)
            };
            for sink in scripts {
                let (script, key) = match sink {
                    ScriptSink::Key(k) => (get_str(step, k), k.as_str()),
                    ScriptSink::ActionInput { uses, input } => {
                        let applies = get_str(step, "uses").is_some_and(|u| uses.is_match(u));
                        let script = applies
                            .then(|| step.get("with").and_then(Value::as_mapping))
                            .flatten()
                            .and_then(|w| get_str(w, input));
                        (script, input.as_str())
                    }
                };
                let Some(script) = script else { continue };
                let (found, cut) = expressions(script);
                if cut {
                    wf.expressions_cut.set(true);
                }
                let flagged: Vec<(&str, String)> = noting(&wf.bounds, |bounds| {
                    found
                        .into_iter()
                        .filter_map(|(full, inner)| {
                            untrusted_source(inner, safe_functions, untrusted, &active, bounds)
                                .map(|u| (full, u.label.clone()))
                        })
                        .collect()
                });
                if flagged.is_empty() {
                    continue;
                }
                let range = wf
                    .layout
                    .step_range(job.index, si, job.steps.len(), wf.text.len());
                let mut cur = Cursor::new(wf.text, range);
                cur.seek_key(key);
                for (full, label) in flagged {
                    out.push(WorkflowHit {
                        rule,
                        range: cur.locate(full),
                        job: job.id.clone(),
                        detail: Some(label),
                        held: None,
                        remark: None,
                    });
                }
            }
        }
    }
}

struct CheckoutSpec<'r> {
    triggers: &'r [String],
    checkout_uses: &'r Regex,
    checkout_inputs: &'r [String],
    head_refs: &'r [Regex],
    run_checkouts: &'r [Regex],
    trusted_guards: &'r [Regex],
    refusal: Option<&'r Refusal>,
}

/// Does one of these required conditions match a trusted guard as a whole? A guard inside an
/// `||`, under a `!` or next to other text proves nothing about the pull request.
fn guarded_by(spec: &CheckoutSpec<'_>, conditions: &[String]) -> bool {
    conditions
        .iter()
        .any(|c| spec.trusted_guards.iter().any(|r| r.is_match(c)))
}

/// What a checkout input can name.
#[derive(Clone, Copy, Debug, Default)]
struct Named {
    /// The code of the pull request or of the triggering run.
    untrusted: bool,
    /// Every untrusted value it can have is one that the checkout action refuses.
    refused: bool,
    /// The same when the action refuses another input of the step.
    refused_beside: bool,
    /// It has one value, and the action refuses it: the step then fetches no code of a fork that
    /// the event names, whatever its other inputs are.
    always_refused: bool,
}

/// What a checkout input with this value can name. A value that is one `${{ }}` expression is
/// split into the values it can yield, and a value that names untrusted code counts unless one of
/// the conditions it requires is a trusted guard. Any other value (text around an expression, or
/// an expression that cannot be read) is one value with no condition.
fn named_by(
    spec: &CheckoutSpec<'_>,
    input: &str,
    value: &str,
    bounds: &Cell<ExpressionBounds>,
) -> Named {
    let head = |v: &str| spec.head_refs.iter().any(|r| r.is_match(v));
    let refused = |v: &str| spec.refusal.is_some_and(|r| r.refuses_value(input, v));
    let refused_beside = |v: &str| spec.refusal.is_some_and(|r| r.refuses_beside(input, v));
    let trimmed = value.trim();
    let single = trimmed.starts_with("${{")
        && trimmed.ends_with("}}")
        && trimmed.matches("${{").count() == 1;
    match single
        .then(|| noting(bounds, |b| github_expressions::alternatives(trimmed, b)))
        .flatten()
    {
        Some(alternatives) => {
            let untrusted: Vec<&str> = alternatives
                .iter()
                .filter(|(conditions, v)| head(v) && !guarded_by(spec, conditions))
                .map(|(_, v)| v.as_str())
                .collect();
            Named {
                untrusted: !untrusted.is_empty(),
                refused: untrusted.iter().all(|v| refused(v)),
                refused_beside: untrusted.iter().all(|v| refused_beside(v)),
                always_refused: matches!(
                    alternatives.as_slice(),
                    [(conditions, v)] if conditions.is_empty() && refused(v)
                ),
            }
        }
        None => Named {
            untrusted: head(value),
            refused: refused(trimmed),
            refused_beside: refused_beside(trimmed),
            always_refused: refused(trimmed),
        },
    }
}

fn untrusted_checkout(
    wf: &Workflow<'_>,
    jobs: &[Job<'_>],
    rule: usize,
    spec: &CheckoutSpec<'_>,
    out: &mut Vec<WorkflowHit>,
) {
    let Some(on) = &wf.triggers else { return };
    if !spec.triggers.iter().any(|t| on.contains(t)) {
        return;
    }
    let guarded = |m: &Mapping| guarded_by(spec, &required_conditions(m, &wf.bounds));
    let covered = spec
        .refusal
        .zip(on_block(&wf.root))
        .is_some_and(|(refusal, on)| refusal.covers(spec.triggers, on));
    let runs_after_failure = LazyCell::new(|| {
        spec.refusal
            .is_some_and(|refusal| refusal.runs_after_failure(&wf.root, &wf.bounds))
    });
    for job in jobs {
        if guarded(job.map) {
            continue;
        }
        for (si, step) in job.steps.iter().enumerate() {
            let Some(step) = step else { continue };
            if guarded(step) {
                continue;
            }
            let range = wf
                .layout
                .step_range(job.index, si, job.steps.len(), wf.text.len());
            let mut cur = Cursor::new(wf.text, range);
            if let Some(uses) = get_str(step, "uses")
                && let Some(action) = spec.checkout_uses.find(uses)
            {
                let with = step.get("with").and_then(Value::as_mapping);
                let inputs: Vec<(&str, String, Named)> = spec
                    .checkout_inputs
                    .iter()
                    .filter_map(|input| {
                        let value = with.and_then(|w| w.get(input.as_str())).and_then(scalar)?;
                        let named = named_by(spec, input, &value, &wf.bounds);
                        Some((input.as_str(), value, named))
                    })
                    .collect();
                let refuses_step = inputs.iter().any(|(_, _, named)| named.always_refused);
                let place = (job.index, si, job.steps.len());
                let verdict = |named: Named| {
                    let Some(refusal) = spec.refusal else {
                        return Verdict::Listed(None);
                    };
                    let version = refusal.version(&Used {
                        reference: uses.get(action.end()..).unwrap_or_default(),
                        comment: refusal::comment_behind(wf.text, &wf.layout, place, uses),
                    });
                    let refused = named.refused || (refuses_step && named.refused_beside);
                    let goes_on = if refusal::goes_on_after_failure(step) {
                        Some(GoesOn::Job)
                    } else {
                        runs_after_failure.then_some(GoesOn::Later)
                    };
                    refusal.verdict(version, refusal.opts_in(with), covered, refused, goes_on)
                };
                for (input, value, named) in inputs {
                    if !named.untrusted {
                        continue;
                    }
                    let (held, remark) = match verdict(named) {
                        Verdict::Held(cause, note) => (Some((cause, note)), None),
                        Verdict::Listed(remark) => (None, remark),
                    };
                    cur.seek_key(input);
                    out.push(WorkflowHit {
                        rule,
                        range: cur.locate(&value),
                        job: job.id.clone(),
                        detail: None,
                        held,
                        remark,
                    });
                }
            }
            if let Some(script) = get_str(step, "run")
                && let Some(m) = spec.run_checkouts.iter().find_map(|r| r.find(script))
            {
                cur.seek_key("run");
                out.push(WorkflowHit {
                    rule,
                    range: cur.locate(m.as_str()),
                    job: job.id.clone(),
                    detail: None,
                    held: None,
                    remark: None,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triggers_in_every_form() {
        let v: Value = serde_yaml_ng::from_str("on: push\n").unwrap();
        assert_eq!(triggers(&v).unwrap().len(), 1);
        let v: Value = serde_yaml_ng::from_str("on: [push, pull_request_target]\n").unwrap();
        assert!(triggers(&v).unwrap().contains("pull_request_target"));
        let v: Value =
            serde_yaml_ng::from_str("on:\n  issues:\n    types: [opened]\n  push: {}\n").unwrap();
        assert!(triggers(&v).unwrap().contains("issues"));
        let v: Value = serde_yaml_ng::from_str("name: x\n").unwrap();
        assert!(triggers(&v).is_none());
    }

    #[test]
    fn expressions_are_split() {
        let (e, cut) = expressions("echo ${{ a }} and ${{b}} ${{ unclosed");
        assert_eq!(e, vec![("${{ a }}", " a "), ("${{b}}", "b")]);
        assert!(!cut);
        assert!(expressions("no expressions").0.is_empty());
        // Past the bound the rest is left out, and the cut is reported.
        let many = "${{ a }} ".repeat(MAX_EXPRESSIONS);
        assert_eq!(
            expressions(&many),
            (vec![("${{ a }}", " a "); MAX_EXPRESSIONS], false)
        );
        let more = many + "${{ b }}";
        let (e, cut) = expressions(&more);
        assert_eq!(e.len(), MAX_EXPRESSIONS);
        assert!(cut);
    }

    #[test]
    fn line_keys() {
        assert_eq!(line_key("run: echo"), Some("run"));
        assert_eq!(line_key("run:"), Some("run"));
        assert_eq!(line_key("\"run\": x"), Some("run"));
        assert_eq!(line_key("'on': [push]"), Some("on"));
        assert_eq!(line_key("echo a:b"), None);
        assert_eq!(line_key("url: http://x"), Some("url"));
        assert_eq!(line_key("no colon"), None);
        assert_eq!(line_key(": empty"), None);
        assert_eq!(line_key("\"unclosed: x"), None);
    }

    #[test]
    fn layout_places_jobs_and_steps() {
        let text = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: one\n      - uses: actions/checkout@v4\n        with:\n          ref: main\n  b:\n    steps:\n    - run: |\n        - not a step\n    - run: two\n";
        let l = Layout::scan(text);
        assert_eq!(l.jobs.len(), 2);
        assert_eq!(l.jobs[0].steps.len(), 2);
        assert_eq!(l.jobs[1].steps.len(), 2);
        let r = l.step_range(1, 1, 2, text.len());
        assert!(text[r].starts_with("    - run: two"));
        // A count mismatch falls back to the whole job.
        let r = l.step_range(0, 0, 3, text.len());
        assert!(text[r].starts_with("  a:"));
        // An unknown job falls back to the whole text.
        assert_eq!(l.step_range(9, 0, 1, text.len()), 0..text.len());
    }

    #[test]
    fn cursor_finds_inside_its_step() {
        let text =
            "jobs:\n  a:\n    steps:\n      - run: echo ${{ x }}\n      - run: echo ${{ x }}\n";
        let l = Layout::scan(text);
        let mut c = Cursor::new(text, l.step_range(0, 1, 2, text.len()));
        c.seek_key("run");
        let r = c.locate("${{ x }}");
        assert_eq!(&text[r.clone()], "${{ x }}");
        assert!(r.start > text.find("${{ x }}").unwrap());
        // Not found verbatim: the rest of the line.
        let mut c = Cursor::new(text, 0..text.len());
        let r = c.locate("missing");
        assert_eq!(&text[r], "jobs:");
    }

    #[test]
    fn hostile_yaml_gives_nothing() {
        let bomb = "a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]\ng: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]\nh: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g]\ni: &i [*h,*h,*h,*h,*h,*h,*h,*h,*h]\n";
        let o = check(bomb.as_bytes(), &[], &[], 10);
        assert!(o.hits.is_empty());
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        let o = check(deep.as_bytes(), &[], &[], 10);
        assert!(o.hits.is_empty());
        assert!(o.unreadable.is_some());
        let o = check(b"\xff\xfe", &[], &[], 10);
        assert!(o.unreadable.is_some());
        let big = "#".repeat(MAX_WORKFLOW_BYTES + 1);
        let o = check(big.as_bytes(), &[], &[], 10);
        assert_eq!(o.capped.len(), 1);
        // Odd shapes: no panic, nothing found.
        for odd in [
            "jobs: 3\n",
            "jobs:\n  - a\n",
            "jobs:\n  a: [1, 2]\n",
            "jobs:\n  a:\n    steps: {x: 1}\n",
            "jobs:\n  a:\n    steps: [1, null, {run: x}]\n",
            "",
            "---\n...\n",
        ] {
            let o = check(odd.as_bytes(), &[], &[], 10);
            assert!(o.hits.is_empty(), "{odd}");
        }
    }
}
