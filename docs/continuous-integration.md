# HunterKai in continuous integration

## Check pull requests on GitHub

Save this as `.github/workflows/hunterkai.yml`:

```yaml
name: HunterKai
on: pull_request    # not pull_request_target, which runs with your secrets
permissions: { contents: read }
jobs:
  hunterkai:
    runs-on: ubuntu-latest
    timeout-minutes: 30    # an example: choose what fits your project
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0, persist-credentials: false }
      - uses: actions/setup-node@v7
        with: { node-version: 22 }
      - run: npm install --global --ignore-scripts hunterkai@0.1.0
      - run: hunterkai audit . --diff "${{ github.event.pull_request.base.sha }}"
```

- The whole tree is analysed, because flows cross files. Only findings whose evidence touches the
  change are listed, and only those fail the job.
- **It needs no key and no secret.** `audit` ignores the pull request's own `.hunterkai/` settings,
  so a change cannot dismiss its own findings.
- **`fetch-depth: 0`** gives Git the commits it compares with. Without them, the report says that it
  could not read the base, lists every finding and counts all of them.
- **`persist-credentials: false`** also matters for the comparison: without it, version 6 and later
  of the checkout action leave an include in `.git/config`. An audit then does not start Git in the
  checkout, says that the base could not be read, lists every finding and counts all of them. The
  same holds for any checkout whose `.git/config` includes another file.
- **Pin the version**, as above. Another version can list other findings.
- **Keep a time limit** (`timeout-minutes`). A change with very many files that were made to be slow can
  take many minutes.

Expect false alarms: precision is unmeasured. Consider letting the job run without making it a
required check until you know how it behaves on your code.

### It is not a complete gate for forks

A pull request can carry a weakness past this job, and the job passes. Among the ways, the simplest
first:

1. **It changes the job.** GitHub runs the workflow file as the pull request has it, so a change can
   take the scan out. Review every change under `.github/workflows` by hand.
2. **Its code is in a folder for tests or examples**, such as `test`, `spec`, `fixtures` or
   `examples`. HunterKai counts the findings there and does not list them. The name of the folder
   decides, so this includes code that runs in production: a route that a framework serves from such a
   folder, for example `app/api/test/route.ts` in Next.js, and a server that `package.json` starts from
   `examples/`. With `--include-tests` these findings are listed and fail the job.
3. **It puts a check that HunterKai cannot work out in front of the dangerous call.** One line is enough,
   for example a call of a library function, also when it lets everything pass. The finding is then
   Plausible: the report only counts it (`Not listed: 1 Plausible`), and the job passes.
   `--show plausible` lists these findings. With
   `--fail-on validated,validated-policy,misuse-present,candidate,plausible` they fail the job too;
   expect many more false alarms then.
   A finding of a rule that is [held for review](reference.md#commands) passes the job in the same way.
4. **Its code is in a file that HunterKai does not read:** one that looks binary or minified (one very
   long line, or a bundler's packed chunk with a content hash in its name) or is larger than 2 MiB, one
   in a vendored folder such as `node_modules`, one in a folder that the change makes a virtual
   environment (a `pyvenv.cfg` and an activation script are enough), or a symbolic link with the name of
   a source file. A minified script is only searched for keys of known formats.
5. **Its JavaScript is in a file with another ending.** Node.js runs `routes.txt` or `routes.d.ts` when
   other code loads it. HunterKai does not read such a file as code, and the text report does not name
   it.
6. **It does not write the dangerous call out.** HunterKai does not see a function whose name the code
   puts together, such as `cp['ex' + 'ec']` or `getattr(os, name)`, nor code in a string that is decoded
   and run. The default report says nothing about it. The same goes for a call through a module that the
   project replaces with a file of its own, such as `subprocess.py`: HunterKai takes the file for the
   module, as Python does for a script beside it.

The report names the changed source files it did not analyse, with the reason, and counts the test
findings it does not list. Read both, and review such files by hand. Neither fails the job by itself, so
a pull request whose only changed file could not be analysed passes. An ignore rule hides no file the
repository tracks; if one still hides a changed source file (for example in a trusted scan of a folder
below the top of the repository), the job fails and names it.

HunterKai can also read a file only in part, for example when it holds code that HunterKai's parser
cannot read, when its declared encoding can change what Python runs, or when a script has `<!--` behind
an expression, which Node.js takes for a comment. **Do not rely on the text report to tell you.** It
names such files, five at most, only when the whole tree has no finding. When it lists findings, it only
counts them, as in `(1 partially)`. When the tree has findings and none touches the change, it mentions
neither such files nor files with another ending. The JSON report (`--format json`) lists both kinds.
None of these files fails the job.

### A change that removes a protection can pass

The job lists a finding when the change touches its evidence, or a call on the way between two of its
steps. A protection can stand elsewhere, for example in a helper function that the change empties. Then
the change touches nothing of the finding it opens, and the job passes. To catch more of these changes,
compare with a scan of the base too. Add this step after the last one, and keep that one:

```yaml
      - env:
          BASE: ${{ github.event.pull_request.base.sha }}
        run: |
          git checkout -q "$BASE"
          hunterkai audit . --format json --output ../base.json
          git checkout -q -
          hunterkai audit . --diff "$BASE" --base-results ../base.json
```

In this step, every finding that the base does not have counts as new, wherever it lies, as long as the
base has no more than the 5,000 findings a JSON report holds. A finding of the base counts as new too
when more is wrong with it now: the base has it only as Plausible and it is a candidate now, or its data
also comes from a new place, such as another route. The step before it, without base results, sees such a
place only when the change is in the function around it: on its line, in its call of a function on the
shown path, or as lines deleted between the two. A finding keeps eight places besides its source, and one
way from each, so both steps can miss a ninth place or a second way from the same place.

Any other finding of the base passes this step, also when the change touches it. That is why the step
before it stays. The job then scans three times and takes about three times as long.

**Both steps together still miss some of these changes.** When HunterKai does not recognise a check, the
base has the same finding with the check as the change has without it. A pull request that takes such a
check out of a helper function passes.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan finished, and nothing matched `--fail-on`. In a diff scan: no finding of these tiers is new. |
| 1 | A finding matched `--fail-on`. In a diff scan: a new one, or an ignore rule of the repository hid a changed source file. |
| 2 | Wrong usage or configuration. |
| 3 | HunterKai could not complete the scan, a stage of the scan failed so that findings may be missing (the report is still written), a call to the model of `--byok` failed while `--fail-on` names `validated`, such calls failed and no candidate could be judged while `--fail-on` names any tier (a diff scan always has such a list), or a full scan with `--fail-on` found no Python or JavaScript/TypeScript file. |

A scan without `--diff` that completes exits with 0 whatever it finds, unless you add `--fail-on` with
[the tiers that should fail it](reference.md#commands).

## Show findings in GitHub code scanning

Write the report as SARIF:

```yaml
      - run: hunterkai audit . --diff "${{ github.event.pull_request.base.sha }}" --format sarif --output hunterkai.sarif
```

Then add an upload step after it, as GitHub describes in [Uploading a SARIF file to
GitHub](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github).
Three things matter:

- **Give the upload step `if: always()`.** A finding makes the scan step exit with 1, and GitHub skips
  the steps after a failed one unless they say otherwise. Without it, the upload runs only when there
  is nothing to show. When the scan step ends with 3, the SARIF file is missing or not complete: read
  the log of that step before you trust what the upload shows.
- The job needs `security-events: write` in its `permissions`. Pull requests from forks get a
  read-only token, so the upload does not work for them.
- The SARIF file of a diff scan holds only the findings that touch the change. Its run property
  `hk.diff` says so, and against what it compared.

Do not print a file written with `--output` into the log of a job, for example with `cat`. JSON and
SARIF files keep names and code of the pull request as they are, and the runner of the job can take
them for its own commands. In what HunterKai prints itself, such commands are made harmless. The answers
of the agent tools are escaped in the same way.

## Start on an existing project

A baseline accepts today's findings, so that only new ones fail a job.

1. On your own machine, in the project: `hunterkai baseline`. It scans, shows how many findings it
   would accept, asks you, and writes `.hunterkai/baseline.json`.
2. Read what you accept, then commit that file.
3. In a job for **your own branches, never for a fork's pull request**, trust the checkout and scan it:

   ```yaml
      - run: hunterkai trust .
      - run: hunterkai scan . --fail-on validated,validated-policy,misuse-present,candidate
   ```

To fail a job on a violation of your [route policy](reference.md#route-inventory-and-route-policy), add
`plausible` to `--fail-on`. It then fails on every other Plausible finding too. No finding gets the tier
`validated-policy` in this version.

The `trust` step is needed because HunterKai ignores a repository's own baseline until you trust the
repository. An accepted finding counts again when the code it rests on changes. See [dismissals and
baselines](reference.md#dismissals-and-baselines).

## Other CI systems

Nothing here depends on GitHub: install the package, check out the history, and run

```sh
hunterkai audit . --diff <base commit>
```

If your CI system gives you a list of changed files instead of a base commit, write it to a file, one
path on each line, relative to the scanned folder, and pass it with `--changed-files <file>`.
