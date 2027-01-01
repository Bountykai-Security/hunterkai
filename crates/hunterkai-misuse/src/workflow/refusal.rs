//! A checkout action that refuses untrusted code itself.
//!
//! From some version on, a checkout action can refuse to fetch the code of a pull request from a
//! fork unless the step opts in. Which versions do, for which triggers and which values, is rule
//! data (`refusal` in `rules/workflows.yaml`). This module answers four questions about a step:
//! which version it uses, whether it opts in, whether the action refuses every way in which the
//! step can name untrusted code, and whether anything of the workflow can run after the refusal.
//! Only a step for which all four answers are known is held at Plausible. Anything else stays
//! listed, with a sentence that says why where there is one.

use std::cell::Cell;
use std::ops::Range;

use hunterkai_core::BlockingCause;
use serde_yaml_ng::{Mapping, Value};

use super::{Layout, line_key, required_conditions, scalar};
use crate::github_expressions::ExpressionBounds;
use crate::lazy_regex::Regex;

/// What the rule data says about an action that refuses untrusted code.
pub(crate) struct Refusal {
    /// The first version of each release line that refuses, sorted.
    pub versions: Vec<Version>,
    /// Matches the whole comment behind a commit id that names a version (group 1).
    pub version_comment: Regex,
    /// The triggers it refuses under, each with the activity types it covers (empty: every one).
    pub triggers: Vec<(String, Vec<String>)>,
    /// For each checkout input, the values that it refuses, each matched as a whole.
    pub values: Vec<(String, Vec<Regex>)>,
    /// The same for values that it refuses only beside a refused value of another input: they name
    /// the code of the event and no other.
    pub beside_refused: Vec<(String, Vec<Regex>)>,
    /// The input that switches the refusal off.
    pub opt_in: String,
    /// Found in the `if:` of a step or a job that can run after a failure.
    pub failure_check: Regex,
    /// Found in an `if:` that asks for success, and matches the condition that does as a whole.
    pub success_named: Regex,
    pub success_required: Regex,
    /// Why a refused checkout is held at Plausible, and the sentence that says so.
    pub cause: BlockingCause,
    pub note: String,
    /// The sentence for a version that does not refuse yet.
    pub earlier: String,
    /// The sentence for a step that does not say which version it uses.
    pub unknown_version: String,
    /// The sentence for a step that opts in.
    pub opted_in: String,
    /// The sentence for a refused step after whose failure the job goes on.
    pub failure_ignored: String,
    /// The sentence for a refused step in a workflow that has something to run after a failure.
    pub runs_after_failure: String,
    /// The sentence for a version that refuses, but not everything this step can fetch.
    pub not_covered: String,
}

/// A released version of an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Version {
    major: u32,
    minor: u32,
    patch: u32,
}

/// The numbers of a version as written: `7`, `7.0` or `7.0.1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Written {
    major: u32,
    minor: Option<u32>,
    patch: Option<u32>,
}

impl Written {
    fn read(text: &str) -> Option<Written> {
        let number = |part: &str| {
            let digits = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| part.parse::<u32>().ok()).flatten()
        };
        let mut parts = text.split('.');
        let written = Written {
            major: number(parts.next()?)?,
            minor: parts.next().map(|p| number(p).ok_or(())).transpose().ok()?,
            patch: parts.next().map(|p| number(p).ok_or(())).transpose().ok()?,
        };
        parts.next().is_none().then_some(written)
    }

    /// The version, when all three numbers are written.
    fn complete(self) -> Option<Version> {
        Some(Version {
            major: self.major,
            minor: self.minor?,
            patch: self.patch?,
        })
    }

    /// The first version it can stand for.
    fn first(self) -> Version {
        Version {
            major: self.major,
            minor: self.minor.unwrap_or(0),
            patch: self.patch.unwrap_or(0),
        }
    }
}

impl Version {
    /// `7.0.1`, with all three numbers.
    pub(crate) fn read(text: &str) -> Option<Version> {
        Written::read(text)?.complete()
    }
}

/// What is known about the version of the action that a step uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Known {
    /// It refuses untrusted code.
    Refuses,
    /// It is older than the first version that does.
    Earlier,
    /// The step does not say which version it is, or it is one the rule data does not know.
    Unknown,
}

/// The `uses:` of a step: what stands behind the `@`, and the comment behind it.
pub(crate) struct Used<'a> {
    pub reference: &'a str,
    pub comment: Option<&'a str>,
}

/// How a workflow goes on after a refused checkout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GoesOn {
    /// The job of the step does, because the step may fail ([`goes_on_after_failure`]).
    Job,
    /// A step or a job does that can run after a failure ([`Refusal::runs_after_failure`]).
    Later,
}

/// Why a checkout finding is held, or what its message begins with when it is not.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Held(BlockingCause, String),
    Listed(Option<String>),
}

impl Refusal {
    /// The verdict on one untrusted value of a step. `refused`: the action refuses this value
    /// whenever its trigger is covered. `on`: the triggers are ([`Refusal::covers`]). `goes_on`:
    /// what can run after the refusal.
    pub(crate) fn verdict(
        &self,
        version: Known,
        opts_in: bool,
        on: bool,
        refused: bool,
        goes_on: Option<GoesOn>,
    ) -> Verdict {
        let sentence = match (version, opts_in) {
            (Known::Refuses, false) if on && refused => match goes_on {
                None => return Verdict::Held(self.cause, self.note.clone()),
                Some(GoesOn::Job) => Some(&self.failure_ignored),
                Some(GoesOn::Later) => Some(&self.runs_after_failure),
            },
            (Known::Refuses, false) => Some(&self.not_covered),
            // The step is no better with a version that refuses where that does not help it.
            (Known::Earlier, _) if on && refused => Some(&self.earlier),
            (Known::Unknown, false) if on && refused => Some(&self.unknown_version),
            (Known::Refuses | Known::Unknown, true) if on => Some(&self.opted_in),
            _ => None,
        };
        Verdict::Listed(sentence.cloned())
    }

    /// Does the action refuse this whole value of a checkout input?
    pub(crate) fn refuses_value(&self, input: &str, value: &str) -> bool {
        any_matches(&self.values, input, value)
    }

    /// Does the action refuse this whole value of a checkout input when it refuses another input of
    /// the step? Not every value: the other input can name a fork, and then the step fetches
    /// nothing, or the base repository, and then this value may still name somebody else's code.
    pub(crate) fn refuses_beside(&self, input: &str, value: &str) -> bool {
        self.refuses_value(input, value) || any_matches(&self.beside_refused, input, value)
    }

    /// Does a step with these inputs switch the refusal off, or may it? The runner reads the
    /// name of an input without regard to case. A value that is no plain word (an expression)
    /// may be `true`.
    pub(crate) fn opts_in(&self, with: Option<&Mapping>) -> bool {
        let Some(with) = with else { return false };
        with.iter()
            .filter(|(name, _)| {
                name.as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(&self.opt_in))
            })
            .any(|(_, value)| match (value, scalar(value)) {
                (Value::Null, _) => false,
                (_, Some(v)) => v.trim().eq_ignore_ascii_case("true") || v.contains("${{"),
                (_, None) => true,
            })
    }

    /// What is known about the version a step uses.
    ///
    /// A tag of three numbers is one release. A tag of one number moves with the releases of its
    /// line, so it is the newest of them. A commit is the version that the comment behind it
    /// names; one number there names the line, and the commit can be any release of it. A branch,
    /// and any other name, says nothing.
    pub(crate) fn version(&self, used: &Used<'_>) -> Known {
        if is_commit(used.reference) {
            let written = used
                .comment
                .and_then(|c| self.version_comment.captures(c))
                .and_then(|c| c.get(1))
                .and_then(|v| Written::read(v.as_str()));
            return written.map_or(Known::Unknown, |w| self.of_commit(w));
        }
        let Some(written) = used.reference.strip_prefix('v').and_then(Written::read) else {
            return Known::Unknown;
        };
        match (written.complete(), written.minor) {
            (Some(release), _) => self.of_release(release),
            (None, None) if self.line(written.major).is_some() => Known::Refuses,
            (None, None) => self.of_release(written.first()),
            (None, Some(_)) => Known::Unknown,
        }
    }

    /// The first version of a release line that refuses.
    fn line(&self, major: u32) -> Option<Version> {
        self.versions.iter().find(|v| v.major == major).copied()
    }

    fn of_release(&self, release: Version) -> Known {
        match (self.line(release.major), self.versions.first()) {
            (Some(first), _) if release >= first => Known::Refuses,
            (Some(_), _) => Known::Earlier,
            // A line before all of these never got the refusal; one after them is not known.
            (None, Some(oldest)) if release < *oldest => Known::Earlier,
            (None, _) => Known::Unknown,
        }
    }

    fn of_commit(&self, written: Written) -> Known {
        match (written.complete(), self.of_release(written.first())) {
            (Some(release), _) => self.of_release(release),
            (None, Known::Earlier) if self.line(written.major).is_some() => Known::Unknown,
            (None, known) => known,
        }
    }

    /// Can a step or a job of this workflow run although another one failed? Every job of the file
    /// counts and every step of each, wherever they stand and whatever they do: a script of any
    /// of them can fetch the code that the action refused.
    pub(crate) fn runs_after_failure(&self, root: &Value, bounds: &Cell<ExpressionBounds>) -> bool {
        let jobs = root.as_mapping().and_then(|m| m.get("jobs"));
        let jobs = jobs.and_then(Value::as_mapping).into_iter().flatten();
        jobs.filter_map(|(_, job)| job.as_mapping()).any(|job| {
            let steps = job.get("steps").and_then(Value::as_sequence);
            let steps = steps.into_iter().flatten().filter_map(Value::as_mapping);
            std::iter::once(job)
                .chain(steps)
                .any(|part| self.can_follow_a_failure(part, bounds))
        })
    }

    /// Can this step or job run after a failure? Without an `if:` it cannot, nor with one that
    /// names no status check function, because success is asked for beside it. An `if:` that names
    /// one says itself when it runs. Only success as a condition that the whole `if:` requires
    /// still asks for it. An `if:` that cannot be read may say anything.
    fn can_follow_a_failure(&self, part: &Mapping, bounds: &Cell<ExpressionBounds>) -> bool {
        let condition = match part.get("if") {
            None | Some(Value::Null) => return false,
            Some(value) => scalar(value),
        };
        let Some(condition) = condition else {
            return true;
        };
        self.failure_check.is_match(&condition)
            || (self.success_named.is_match(&condition)
                && !required_conditions(part, bounds)
                    .iter()
                    .any(|c| self.success_required.is_match(c)))
    }

    /// Does the action refuse under every way in which this workflow can start with privileges?
    /// `privileged` are the rule's triggers; `on` is the workflow's `on:`.
    pub(crate) fn covers(&self, privileged: &[String], on: &Value) -> bool {
        // A called workflow runs under its caller's trigger, which can be any.
        if activity(on, "workflow_call").is_some() {
            return false;
        }
        privileged.iter().all(|trigger| {
            let Some(types) = activity(on, trigger) else {
                return true;
            };
            let covered = self.triggers.iter().find(|(name, _)| name == trigger);
            covered.is_some_and(|(_, covered)| {
                covered.is_empty()
                    || match types {
                        Activity::Default => true,
                        Activity::Types(types) => types.iter().all(|t| covered.contains(t)),
                        Activity::Unread => false,
                    }
            })
        })
    }
}

/// Does the job go on when this step fails, or may it? Without `continue-on-error` it does not. A
/// value that is no plain `false` (an expression) may be `true`. The key of the same name on a job
/// is another one: it lets other jobs go on.
pub(crate) fn goes_on_after_failure(step: &Mapping) -> bool {
    match step.get("continue-on-error") {
        None | Some(Value::Null) => false,
        Some(value) => scalar(value).is_none_or(|v| !v.trim().eq_ignore_ascii_case("false")),
    }
}

/// Is this whole value one of those listed for a checkout input?
fn any_matches(listed: &[(String, Vec<Regex>)], input: &str, value: &str) -> bool {
    listed
        .iter()
        .any(|(name, values)| name == input && values.iter().any(|v| v.is_match(value)))
}

/// Is this reference a whole commit id (SHA-1 or SHA-256)?
fn is_commit(reference: &str) -> bool {
    matches!(reference.len(), 40 | 64) && reference.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The activity types that start a workflow for one trigger.
enum Activity {
    /// None are named: the trigger's own default ones.
    Default,
    Types(Vec<String>),
    /// They are named in a way that is not read.
    Unread,
}

/// The activity of `trigger` in a workflow's `on:`; None when it is no trigger of the workflow.
fn activity(on: &Value, trigger: &str) -> Option<Activity> {
    let options = match on {
        Value::String(s) => return (s == trigger).then_some(Activity::Default),
        Value::Sequence(items) => {
            let named = items.iter().any(|i| i.as_str() == Some(trigger));
            return named.then_some(Activity::Default);
        }
        Value::Mapping(m) => m.get(trigger)?,
        _ => return None,
    };
    let types = match options {
        Value::Null => return Some(Activity::Default),
        Value::Mapping(m) => match m.get("types") {
            None | Some(Value::Null) => return Some(Activity::Default),
            Some(types) => types,
        },
        _ => return Some(Activity::Unread),
    };
    let named: Option<Vec<String>> = match types {
        Value::String(one) => Some(vec![one.clone()]),
        Value::Sequence(all) if !all.is_empty() => {
            all.iter().map(|t| t.as_str().map(str::to_string)).collect()
        }
        _ => None,
    };
    Some(named.map_or(Activity::Unread, Activity::Types))
}

/// The comment behind the `uses:` of a step, on the same line. None when the text does not show
/// where the step stands, or holds the value in another form.
pub(crate) fn comment_behind<'t>(
    text: &'t str,
    layout: &Layout,
    (job, step, steps_in_job): (usize, usize, usize),
    uses: &str,
) -> Option<&'t str> {
    let place: Range<usize> = layout.placed_step(job, step, steps_in_job)?;
    text.get(place)?.lines().find_map(|line| {
        let entry = line.trim_start_matches(' ');
        let entry = entry
            .strip_prefix('-')
            .map_or(entry, |rest| rest.trim_start_matches(' '));
        if line_key(entry) != Some("uses") {
            return None;
        }
        let value = entry.split_once(':')?.1.trim_start();
        let behind = match value.chars().next()? {
            quote @ ('"' | '\'') => value
                .strip_prefix(quote)?
                .strip_prefix(uses)?
                .strip_prefix(quote)?,
            _ => value.strip_prefix(uses)?,
        };
        // A `#` begins a comment only behind white space.
        let comment = behind.trim_start();
        let comment = (comment.len() < behind.len()).then_some(comment)?;
        Some(comment.strip_prefix('#')?.trim())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{Body, catalog};
    use crate::workflow::WorkflowCheck;

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    /// The refusal of the shipped rule.
    fn shipped() -> &'static Refusal {
        catalog()
            .rules
            .iter()
            .find_map(|rule| match &rule.body {
                Body::Workflow(WorkflowCheck::UntrustedCheckout {
                    refusal: Some(refusal),
                    ..
                }) => Some(&**refusal),
                _ => None,
            })
            .expect("the shipped checkout rule knows the refusal")
    }

    fn yaml(text: &str) -> Value {
        serde_yaml_ng::from_str(text).unwrap()
    }

    #[test]
    fn a_tag_is_a_release_or_the_newest_one_of_its_line() {
        let known = |reference| {
            shipped().version(&Used {
                reference,
                comment: None,
            })
        };
        for tag in ["v2", "v3", "v4", "v5", "v6", "v7", "v2.8.0", "v3.7.0"] {
            assert_eq!(known(tag), Known::Refuses, "{tag}");
        }
        for tag in ["v4.4.0", "v4.10.2", "v5.1.0", "v6.1.0", "v7.0.0", "v7.0.1"] {
            assert_eq!(known(tag), Known::Refuses, "{tag}");
        }
        for tag in ["v1", "v1.2.0", "v2.7.0", "v3.6.0", "v4.3.1", "v5.0.1"] {
            assert_eq!(known(tag), Known::Earlier, "{tag}");
        }
        assert_eq!(known("v6.0.3"), Known::Earlier);
        // A line that the data does not name, a branch, and what is no version at all.
        for other in [
            "v8",
            "v8.0.0",
            "v7.0",
            "7.0.1",
            "v7.0.1-beta",
            "v7.0.1.2",
            "v",
            "v7.",
            "v.7.0",
            "v+7.0.1",
            "v99999999999.0.0",
            "main",
            "releases/v7",
            "",
            COMMIT,
            "0123456",
        ] {
            assert_eq!(known(other), Known::Unknown, "{other}");
        }
    }

    #[test]
    fn a_commit_is_the_version_that_its_comment_names() {
        let known = |comment| {
            shipped().version(&Used {
                reference: COMMIT,
                comment: Some(comment),
            })
        };
        let link = "https://github.com/actions/checkout/releases/tag/v6.1.0";
        for comment in ["v7.0.1", "7.0.1", "v4.4.0", "v7", "v7.0", link] {
            assert_eq!(known(comment), Known::Refuses, "{comment}");
        }
        for comment in ["v4.3.1", "v6.0.3", "v1", "v1.0.0"] {
            assert_eq!(known(comment), Known::Earlier, "{comment}");
        }
        // The line of the tag is known, not which of its releases this commit was.
        for comment in ["v4", "v6", "v6.1", "v4.3"] {
            let unsure = known(comment);
            assert_ne!(unsure, Known::Earlier, "{comment}");
            assert_eq!(unsure == Known::Refuses, comment == "v6.1", "{comment}");
        }
        for comment in [
            "",
            "main",
            "v8",
            "was v7.0.1",
            "v7.0.1 soon",
            "v7.0.1, not v4.3.1",
            "v7.0.1-rc",
            "tag v7.0.1",
            "https://example.com/releases/tag/v7.0.1",
        ] {
            assert_eq!(known(comment), Known::Unknown, "{comment}");
        }
        // The comment behind a tag says nothing: the tag does.
        let tag = Used {
            reference: "v4.3.1",
            comment: Some("v7.0.1"),
        };
        assert_eq!(shipped().version(&tag), Known::Earlier);
        // A SHA-256 commit id.
        let long = "0123456789abcdef".repeat(4);
        let long = Used {
            reference: &long,
            comment: Some("v7.0.1"),
        };
        assert_eq!(shipped().version(&long), Known::Refuses);
    }

    #[test]
    fn only_a_plain_other_word_does_not_opt_in() {
        let opts_in = |with: &str| shipped().opts_in(yaml(with).as_mapping());
        for with in [
            "allow-unsafe-pr-checkout: true",
            "allow-unsafe-pr-checkout: 'true'",
            "allow-unsafe-pr-checkout: ' TRUE '",
            "ALLOW-UNSAFE-PR-CHECKOUT: true",
            "allow-unsafe-pr-checkout: ${{ inputs.forks }}",
            "allow-unsafe-pr-checkout: [true]",
            "{allow-unsafe-pr-checkout: false, Allow-Unsafe-PR-Checkout: true}",
        ] {
            assert!(opts_in(with), "{with}");
        }
        for with in [
            "ref: main",
            "allow-unsafe-pr-checkout: false",
            "allow-unsafe-pr-checkout: 'yes'",
            "allow-unsafe-pr-checkout: 1",
            "allow-unsafe-pr-checkout:",
            "allow-unsafe-pr-checkout: ''",
        ] {
            assert!(!opts_in(with), "{with}");
        }
        assert!(!shipped().opts_in(None));
    }

    #[test]
    fn only_a_plain_false_ends_the_job() {
        let goes_on = |step: &str| goes_on_after_failure(yaml(step).as_mapping().unwrap());
        for step in [
            "continue-on-error: true",
            "continue-on-error: 'true'",
            "continue-on-error: ${{ matrix.optional }}",
            "continue-on-error: 1",
            "continue-on-error: [false]",
        ] {
            assert!(goes_on(step), "{step}");
        }
        for step in [
            "uses: actions/checkout@v7",
            "continue-on-error: false",
            "continue-on-error: 'false'",
            "continue-on-error:",
            "with: {continue-on-error: true}",
        ] {
            assert!(!goes_on(step), "{step}");
        }
    }

    #[test]
    fn a_status_check_function_lets_a_step_run_after_a_failure() {
        let follows = |step: &str| {
            let bounds = Cell::new(ExpressionBounds::default());
            shipped().can_follow_a_failure(yaml(step).as_mapping().unwrap(), &bounds)
        };
        for step in [
            "if: always()",
            "if: ${{ failure() }}",
            "if: cancelled()",
            "if: '!cancelled()'",
            "if: \"${{ ! Cancelled( ) }}\"",
            "if: ALWAYS ()",
            "if: failure('measure')",
            "if: github.event.number > 9 && (failure() || success())",
            "if: success() && !failure()",
            "if: >-\n  github.event.number > 9\n  && always\n  ()",
            "if: format('{0}', always()) == 'true'",
            // In a text it does nothing, and an expression that is not read may do anything.
            "if: contains(github.event.pull_request.title, 'always()')",
            "if: always() &&",
            // Success replaces the default check too, and here the condition does not require it.
            "if: '!success()'",
            "if: success() == false",
            "if: success() || github.event.number > 9",
            "if: success( ) &&",
            // No condition that this can read.
            "if: [success()]",
        ] {
            assert!(follows(step), "{step}");
        }
        for step in [
            "run: make",
            "if:",
            "if: true",
            "if: success()",
            "if: ${{ Success( ) && github.event.number > 9 }}",
            "if: (github.event.number > 9 && success())",
            "if: github.event.action == 'opened'",
            "if: steps.measure.outcome == 'failure'",
            "if: contains(github.event.pull_request.title, 'always')",
            "if: startsWith(github.head_ref, 'on-failure')",
            "name: always()",
        ] {
            assert!(!follows(step), "{step}");
        }
    }

    #[test]
    fn every_job_and_every_step_of_the_file_counts() {
        let runs = |jobs: &str| {
            let bounds = Cell::new(ExpressionBounds::default());
            shipped().runs_after_failure(&yaml(&format!("jobs: {jobs}")), &bounds)
        };
        for jobs in [
            "{a: {steps: [{run: make}, {if: always(), run: make}]}}",
            "{a: {steps: [{if: failure(), run: make}, {run: make}]}}",
            "{a: {steps: [{run: make}]}, b: {needs: a, if: always(), steps: [{run: make}]}}",
            "{a: {steps: [{run: make}]}, b: {steps: [{run: make, if: cancelled()}]}}",
            // A job that calls another workflow has no steps.
            "{a: {steps: [{run: make}]}, b: {if: failure(), uses: ./.github/workflows/b.yml}}",
        ] {
            assert!(runs(jobs), "{jobs}");
        }
        for jobs in [
            "{a: {steps: [{run: make}, {if: success(), run: make}]}}",
            "{a: {steps: [{run: echo always()}]}, b: {needs: a, if: github.event.number > 9}}",
            "{a: {steps: [always()]}, b: failure(), c: }",
            "[{if: always()}]",
            "",
        ] {
            assert!(!runs(jobs), "{jobs}");
        }
    }

    #[test]
    fn every_privileged_trigger_has_to_be_covered() {
        let privileged = ["pull_request_target", "workflow_run", "issue_comment"];
        let privileged: Vec<String> = privileged.iter().map(|t| t.to_string()).collect();
        let covers = |on: &str| shipped().covers(&privileged, &yaml(on));
        for on in [
            "pull_request_target",
            "[push, pull_request_target]",
            "{pull_request_target: , workflow_run: {workflows: [Docs]}}",
            "pull_request_target: {branches: [main]}",
            "pull_request_target: {types: [opened, synchronize, reopened]}",
            "pull_request_target: {types: opened}",
            "pull_request_target: {types: }",
            "workflow_run: {workflows: [Docs], types: [requested, completed]}",
        ] {
            assert!(covers(on), "{on}");
        }
        for on in [
            "issue_comment",
            "[pull_request_target, issue_comment]",
            "[pull_request_target, workflow_call]",
            "{workflow_run: {workflows: [Docs]}, workflow_call: {inputs: {}}}",
            "pull_request_target: {types: [opened, labeled]}",
            "pull_request_target: {types: closed}",
            "pull_request_target: {types: []}",
            "pull_request_target: {types: [opened, 3]}",
            "pull_request_target: {types: {opened: true}}",
            "pull_request_target: [opened]",
        ] {
            assert!(!covers(on), "{on}");
        }
    }

    #[test]
    fn the_comment_stands_behind_the_step_it_belongs_to() {
        let behind = |step: &str| {
            let text = format!("on: push\njobs:\n  docs:\n    steps:\n      - run: make\n{step}");
            let layout = Layout::scan(&text);
            comment_behind(&text, &layout, (0, 1, 2), "actions/checkout@v7").map(str::to_string)
        };
        let some = |comment: &str| Some(comment.to_string());
        assert_eq!(behind("      - uses: actions/checkout@v7 # a\n"), some("a"));
        assert_eq!(
            behind("      - name: x\n        uses:   'actions/checkout@v7'\t#a # b\r\n"),
            some("a # b")
        );
        assert_eq!(
            behind("      - \"uses\": \"actions/checkout@v7\" #\n"),
            some("")
        );
        // No comment, one on another line, text that YAML reads as part of the value, another
        // value, and a step in braces, whose key the text does not show.
        for step in [
            "      - uses: actions/checkout@v7\n",
            "      # a\n      - uses: actions/checkout@v7\n        # b\n",
            "      - uses: actions/checkout@v7#a\n",
            "      - uses: actions/checkout@v70 # a\n",
            "      - uses: 'actions/checkout@v7\" # a\n",
            "      - {uses: actions/checkout@v7} # a\n",
            "      - uses:\n",
        ] {
            assert_eq!(behind(step), None, "{step}");
        }
        // A step that the text does not place has no comment.
        let text = "jobs:\n  docs:\n    steps: [{uses: actions/checkout@v7}] # a\n";
        let layout = Layout::scan(text);
        assert_eq!(
            comment_behind(text, &layout, (0, 0, 1), "actions/checkout@v7"),
            None
        );
    }

    #[test]
    fn the_sentence_says_what_is_missing() {
        let refusal = shipped();
        let sentence = |version, opts_in, on, refused, goes_on| match refusal
            .verdict(version, opts_in, on, refused, goes_on)
        {
            Verdict::Held(..) => "held",
            Verdict::Listed(None) => "",
            Verdict::Listed(Some(s)) if s == refusal.earlier => "earlier",
            Verdict::Listed(Some(s)) if s == refusal.unknown_version => "unknown",
            Verdict::Listed(Some(s)) if s == refusal.opted_in => "opted in",
            Verdict::Listed(Some(s)) if s == refusal.failure_ignored => "failure ignored",
            Verdict::Listed(Some(s)) if s == refusal.runs_after_failure => "runs after failure",
            Verdict::Listed(Some(_)) => "not covered",
        };
        let says = |version, opts_in, on, refused| sentence(version, opts_in, on, refused, None);
        assert_eq!(says(Known::Refuses, false, true, true), "held");
        assert_eq!(says(Known::Refuses, false, true, false), "not covered");
        assert_eq!(says(Known::Refuses, false, false, true), "not covered");
        assert_eq!(says(Known::Refuses, true, true, true), "opted in");
        assert_eq!(says(Known::Unknown, true, true, false), "opted in");
        assert_eq!(says(Known::Earlier, true, true, true), "earlier");
        // An update alone would not help here.
        assert_eq!(says(Known::Earlier, false, false, true), "");
        assert_eq!(says(Known::Earlier, false, true, false), "");
        assert_eq!(says(Known::Unknown, false, true, true), "unknown");
        assert_eq!(says(Known::Unknown, false, true, false), "");
        assert_eq!(says(Known::Unknown, false, false, true), "");
        assert_eq!(says(Known::Refuses, true, false, true), "");
        // A workflow that goes on after the refusal: what the step lacks before that is said first.
        for (goes_on, what) in [
            (GoesOn::Job, "failure ignored"),
            (GoesOn::Later, "runs after failure"),
        ] {
            let after = |version, opts_in, on, refused| {
                sentence(version, opts_in, on, refused, Some(goes_on))
            };
            assert_eq!(after(Known::Refuses, false, true, true), what);
            assert_eq!(after(Known::Refuses, false, true, false), "not covered");
            assert_eq!(after(Known::Refuses, true, true, true), "opted in");
            assert_eq!(after(Known::Earlier, false, true, true), "earlier");
            assert_eq!(after(Known::Unknown, false, true, true), "unknown");
        }
    }
}
