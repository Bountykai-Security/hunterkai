# Do not run pull request code in privileged workflows

**Applies to:** `gha.untrusted-checkout`. CWE-829, CWE-94.

## Why

Workflows triggered by `pull_request_target`, `workflow_run` or `issue_comment` run in the
context of the base repository: they get a token that can usually write to it, and access to
its secrets, even when the event comes from a fork. That is safe only as long as they run the
base repository's own code.

Checking out the pull request's head (or the triggering run's head) brings the contributor's
code into that privileged job. Any later step that builds, installs, tests or even lints it
(`npm install` runs package scripts, build tools read configuration files that can run code)
runs the contributor's code with the base repository's token and secrets. Approval labels or
comment commands do not help much: the contributor can push new commits after the approval.

Since June 2026 `actions/checkout` refuses the code of a fork by default under
`pull_request_target` and `workflow_run`. The first releases that do are v7.0.0, v6.1.0, v5.1.0,
v4.4.0, v3.7.0 and v2.8.0. An older release, any v1, or a commit from before them still fetches that
code.

## Fix

First, use a version of `actions/checkout` that refuses the code of a fork: `v7`, or the newest
release of the line you use. A tag such as `v4` has it already; a full version (`v4.3.1`) or a
commit id has to be updated. On GitHub Enterprise Server a tag is the release that came with the
server, which may be older. Keep the version in a comment behind a commit id
(`actions/checkout@<commit> # v7.0.1`), so that people and tools can see it. Do not set
`allow-unsafe-pr-checkout: true`: it switches the protection off and brings the danger back.

The updated step fails for a pull request from a fork. If you need its code, split the work in
two:

1. Build and test untrusted code in a workflow triggered by `pull_request`. It runs without
   secrets and with a read-only token. Upload what the privileged step needs as an artifact.
2. In the privileged workflow (`workflow_run` or `pull_request_target`), download the artifact
   and treat it as untrusted data: never execute it, validate it before use.

```yaml
# privileged.yml
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  comment:
    runs-on: ubuntu-latest
    permissions:
      pull-requests: write
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: results
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ secrets.GITHUB_TOKEN }}
      - run: ./post-results.sh results.json   # base repository code, reads data only
```

The update alone is not enough where the action does not look:

- under `issue_comment` and every trigger other than `pull_request_target` and `workflow_run`, also
  when another workflow with such a trigger calls this one;
- for the name of a branch alone (`github.head_ref`), which the action looks up in the base
  repository;
- for the number of a pull request that the workflow looks up itself, also in
  `github.event.workflow_run.pull_requests`. In a run that no fork started, for example after a
  push, the action refuses nothing, and that list can hold pull requests of other repositories with
  the numbers they have there;
- for code that a script fetches itself (`git fetch`, `git pull`, `gh pr checkout`) or takes from an
  artifact. A refused checkout stops such a script only when nothing runs after the failure. The job
  goes on when the step sets `continue-on-error: true`, so leave that out. A later step, or another
  job, still runs when its `if:` holds `always()`, `failure()` or `cancelled()` (also
  `!cancelled()`). Take these out, or make sure that nothing which runs then fetches or starts the
  code of the pull request;
- for a pull request whose fork was deleted. The event then names no fork, so nothing is refused.
  Leave activity that can come later, such as `edited`, `labeled` or `closed`, out of the `types:`
  of `pull_request_target`.

One case is not known: whether the action still refuses under `workflow_run` when the fork was
deleted before that run started. GitHub documents that this event always names the head repository,
but its records of past runs name none once the fork is gone. A job that requires the same repository
(see below) is safe either way: without a head repository the comparison is false.

If a privileged job really must check out pull request code (for example to read changed
files), this needs `allow-unsafe-pr-checkout: true`. Check the code out into a separate
directory, never execute anything from it, set `persist-credentials: false`, and keep
`permissions:` minimal.

## When the finding does not apply

HunterKai says that the checkout is refused when the step uses a version of `actions/checkout` that
is known to refuse the code of a fork, does not opt in, and fetches nothing that the action lets
through, and when nothing of the workflow can run after the refusal. The version is known from a
tag or from the comment behind a commit id. HunterKai does not look at what a step with `always()`,
`failure()` or `cancelled()` does: any one in the workflow is reason enough not to say so, also a
harmless one that only stores a log. The finding becomes real as soon as somebody opts in, goes
back to an older version or adds such a step that fetches the code, and also if the action does not
refuse in the unknown case above.

Jobs and steps restricted to pull requests from the same repository only run code from people
who can already push, and are skipped. The restriction must be a condition the `if:` requires
as a whole, for example `if: github.event.pull_request.head.repo.full_name ==
github.repository`, alone or as one operand of a top-level `&&` chain (`workflow_run` jobs
compare `github.event.workflow_run.head_repository.full_name` the same way). A checkout value
chosen by such a chain (`full_name == github.repository && <head sha> || github.sha`) is
skipped too.

These do not restrict anything and keep the finding:

- the comparison inside an `||`, or under a `!`;
- a test of the fork flag (`head.repo.fork == false`, `!head.repo.fork`): when the fork is
  deleted the pull request has no head repository, and workflow expressions read the missing
  flag as false, so the test holds for a pull request whose code its author still controls.

Make such a condition explicit if that is the intent.

GitHub blocks `pull_request_target` by default in public repositories since 2 December 2026, unless
an event policy of the repository or its organization allows it. HunterKai does not see such a
policy, so it reports the finding either way.
