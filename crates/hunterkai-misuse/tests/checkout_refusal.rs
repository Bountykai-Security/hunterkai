//! A checkout action that refuses the code of a fork: a workflow that uses such a version is held
//! at Plausible, the same workflow with an older one is misuse present, and a workflow that leaves
//! the code of the pull request alone has no finding.

use hunterkai_core::{BlockingCause, FileKind};
use hunterkai_misuse::{CheckOptions, FileInput, MisuseFinding, check_file_with};

const HELD: Option<BlockingCause> = Some(BlockingCause::AssumedSafeUse);

fn check(src: &str) -> Vec<MisuseFinding> {
    let path = ".github/workflows/screenshots.yml";
    let report = check_file_with(
        &FileInput {
            path,
            kind: FileKind::from_path(path),
            bytes: src.as_bytes(),
            units: &[],
        },
        &CheckOptions::default(),
    );
    assert!(report.capped.is_empty(), "{:?}", report.capped);
    assert!(report.not_checked.is_empty(), "{:?}", report.not_checked);
    report.findings
}

/// The first line and the cause of each finding.
fn causes(src: &str) -> Vec<(u32, Option<BlockingCause>)> {
    let of = |f: MisuseFinding| (f.span.start_line, f.blocking_cause);
    check(src).into_iter().map(of).collect()
}

/// Takes pictures of the pages of a pull request, in two jobs.
const WORKFLOW: &str = "\
name: Screenshots
on:
  pull_request_target:
    paths: ['pages/**']
permissions:
  pull-requests: write
jobs:
  before:
    runs-on: ubuntu-latest
    steps:
      - uses: FIRST
      - run: ./scripts/screenshots.sh before
  after:
    runs-on: ubuntu-latest
    steps:
      - name: Pages of the pull request
        uses: SECOND
        with:
          ref: ${{ github.event.pull_request.head.ref }}
          repository: ${{ github.event.pull_request.head.repo.full_name }}
          persist-credentials: false
      - uses: actions/setup-node@v5
      - run: npm ci && ./scripts/screenshots.sh after
";

fn with(first: &str, second: &str) -> String {
    WORKFLOW.replace("FIRST", first).replace("SECOND", second)
}

#[test]
fn the_version_of_the_step_decides() {
    let now = "actions/checkout@89abcdef0123456789abcdef0123456789abcdef # v7.0.1";
    let before = "actions/checkout@0123456789abcdef0123456789abcdef01234567 # v6.0.3";
    let held = causes(&with(before, now));
    assert_eq!(held.len(), 2, "the branch and the repository: {held:?}");
    assert!(held.iter().all(|(_, cause)| *cause == HELD), "{held:?}");
    let listed = causes(&with(now, before));
    assert!(
        listed.iter().all(|(_, cause)| cause.is_none()),
        "{listed:?}"
    );
    // The place of a finding does not depend on the version.
    let lines = |found: &[(u32, Option<BlockingCause>)]| -> Vec<u32> {
        found.iter().map(|(line, _)| *line).collect()
    };
    assert_eq!(lines(&held), lines(&listed));
}

#[test]
fn the_message_says_why_and_what_to_do() {
    for finding in check(&with("actions/checkout@v7", "actions/checkout@v7")) {
        let message = finding.message;
        assert!(message.starts_with("This version of actions/checkout refuses"));
        assert!(message.contains("allow-unsafe-pr-checkout: true"));
        assert!(message.contains("an older version"));
        // What is not known is said too.
        assert!(message.contains("One thing is not known"));
        // What the rule says follows the sentence.
        assert!(message.contains("This workflow runs with the base repository's privileges"));
    }
    for finding in check(&with("actions/checkout@v7", "actions/checkout@v5.0.1")) {
        let message = finding.message;
        assert!(message.starts_with("Update actions/checkout first"));
        assert!(message.contains("which brings the danger back"));
    }
}

#[test]
fn the_message_claims_no_more_than_the_step_shows() {
    let step = with("actions/checkout@v7", "actions/checkout@v7");
    let opting = |value: &str| {
        let input =
            format!("persist-credentials: false\n          allow-unsafe-pr-checkout: {value}");
        step.replace("persist-credentials: false", &input)
    };
    // The input is on, or an expression that may be: the same sentence is true for both.
    for value in ["true", "${{ vars.PICTURES_OF_FORKS }}"] {
        let found = check(&opting(value));
        assert_eq!(found.len(), 2, "{value}");
        for finding in found {
            assert_eq!(finding.blocking_cause, None, "{value}");
            let message = finding.message;
            assert!(message.contains("`allow-unsafe-pr-checkout`. Wherever that is true"));
            assert!(!message.contains("switches off"), "{message}");
        }
    }
    let off = causes(&opting("false"));
    assert!(off.iter().all(|(_, cause)| *cause == HELD), "{off:?}");
}

#[test]
fn line_ends_and_a_byte_order_mark_change_nothing() {
    let commit = "actions/checkout@0123456789abcdef0123456789abcdef01234567 # v7.0.1";
    let unix = with(commit, commit);
    let windows = format!("\u{feff}{}", unix.replace('\n', "\r\n"));
    assert_eq!(causes(&windows), causes(&unix));
    assert!(causes(&unix).iter().all(|(_, cause)| *cause == HELD));
}

#[test]
fn a_comment_that_the_text_does_not_place_counts_for_nothing() {
    // Steps in brackets: nothing shows which step the comment belongs to.
    let flow = "\
on: pull_request_target
jobs:
  after:
    runs-on: ubuntu-latest
    steps: [{uses: actions/checkout@0123456789abcdef0123456789abcdef01234567, with: {ref: '${{ github.event.pull_request.head.sha }}'}}] # v7.0.1
";
    assert_eq!(causes(flow).len(), 1);
    assert!(causes(flow).iter().all(|(_, cause)| cause.is_none()));
    // The tag needs no comment.
    let tag = flow.replace("0123456789abcdef0123456789abcdef01234567", "v7");
    assert_eq!(causes(&tag).len(), 1);
    assert!(causes(&tag).iter().all(|(_, cause)| *cause == HELD));
}

#[test]
fn a_refusal_that_the_job_ignores_does_not_hide_what_a_script_fetches() {
    let refused = with("actions/checkout@v7", "actions/checkout@v7");
    let ignored = refused.replace(
        "        uses: actions/checkout@v7\n        with:",
        "        uses: actions/checkout@v7\n        continue-on-error: true\n        with:",
    );
    assert_ne!(ignored, refused);
    let held = |src: &str| -> Vec<bool> {
        let of = |(_, cause)| cause == HELD;
        causes(src).into_iter().map(of).collect()
    };
    assert_eq!(held(&refused), [true, true]);
    assert_eq!(held(&ignored), [false, false]);
    for finding in check(&ignored) {
        let message = finding.message;
        assert!(message.contains("the step sets `continue-on-error`"));
    }
    // The script is found whatever becomes of the checkout before it.
    let pulled = |src: &str| {
        src.replace(
            "npm ci &&",
            "git pull origin \"refs/pull/$NUMBER/head\" && npm ci &&",
        )
    };
    assert_eq!(held(&pulled(&refused)), [true, true, false]);
    assert_eq!(held(&pulled(&ignored)), [false, false, false]);
}

/// The refusal ends its job. Whatever else of the workflow asks to run after a failure can still
/// fetch the code, so the checkout stays listed, wherever that stands and whatever it does.
#[test]
fn a_step_or_a_job_that_runs_after_a_failure_keeps_the_checkout_listed() {
    let refused = with("actions/checkout@v7", "actions/checkout@v7");
    let held = |src: &str| -> Vec<bool> {
        let of = |(_, cause)| cause == HELD;
        causes(src).into_iter().map(of).collect()
    };
    assert_eq!(held(&refused), [true, true]);
    for (place, on) in [
        // A step of the same job, one of the other job, and each of the two jobs.
        ("      - uses: actions/setup-node@v5\n", "        "),
        ("      - run: ./scripts/screenshots.sh before\n", "        "),
        ("  before:\n", "    "),
        ("  after:\n", "    "),
    ] {
        let conditional = |condition: &str| {
            let with_if = format!("{place}{on}if: {condition}\n");
            let src = refused.replace(place, &with_if);
            assert_ne!(src, refused, "{place}");
            src
        };
        for condition in [
            "always()",
            "${{ failure() }}",
            "\"!cancelled()\"",
            "'!success()'",
        ] {
            let src = conditional(condition);
            assert_eq!(held(&src), [false, false], "{place} {condition}");
            for finding in check(&src) {
                let message = finding.message;
                assert!(message.contains("can run after that failure"), "{message}");
                assert!(message.contains("HunterKai did not look at what it does"));
            }
        }
        for condition in ["success()", "github.event.number > 9"] {
            let src = conditional(condition);
            assert_eq!(held(&src), [true, true], "{place} {condition}");
        }
    }
}

#[test]
fn a_workflow_that_runs_only_its_own_code_has_no_finding() {
    // The two halves of the split: the first has no secrets, the second fetches a result only.
    let build = WORKFLOW
        .replace("pull_request_target", "pull_request")
        .replace("  pull-requests: write", "  contents: read");
    let build = build
        .replace("FIRST", "actions/checkout@v7")
        .replace("SECOND", "actions/checkout@v7");
    assert!(check(&build).is_empty());
    let publish = "\
on:
  workflow_run:
    workflows: [Screenshots]
    types: [completed]
jobs:
  comment:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/download-artifact@v5
        with:
          name: screenshots
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ github.token }}
      - run: ./scripts/comment.sh screenshots
";
    assert!(check(publish).is_empty());
}
