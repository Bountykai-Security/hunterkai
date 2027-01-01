# Test fixtures

Synthetic code for HunterKai's end-to-end tests. Every file was written for HunterKai: small,
realistic modules in the style of real Flask, Django, FastAPI, Express, Next.js, Vue and Svelte
projects. No code, file name, route or finding comes from a real application, and nothing here is
ever executed. The engine only reads it.

## Layout

```
tests/fixtures/
  expected.yaml      the expected result for every file below
  python/<class>/    Python cases, one directory per vulnerability class
  js/<class>/        JavaScript and TypeScript cases (also TSX, Vue and Svelte components)
  hostile/<case>/    inputs that try to break the engine or hide flows (see hostile/README.md)
  routes/            applications for the route inventory and the route policy, with their own
                     test (see routes/README.md); not part of the flow corpus below
```

`<class>` is a class id from `hunterkai_core::VulnClass` (`sql-injection`, `ssrf`,
`weak-crypto` and so on).

- **Flow classes:** `sql-injection`, `nosql-injection`, `command-injection`, `code-injection`,
  `template-injection`, `path-traversal`, `ssrf`, `xxe`, `deserialization`, `open-redirect`,
  `xss-reflected`, `xss-dom` (JS only), `xss-stored`, `mass-assignment`, `prototype-pollution`
  (JS only) and `file-upload`.
- **Misuse classes:** `weak-crypto`, `tls-misuse`, `hardcoded-secret`, `misconfiguration`,
  `broken-auth` (mostly JWT misuse) and `csrf`.

### Cases

A **case** is one scan unit:

- a file directly inside `<lang>/<class>/` is a single-file case;
- a directory directly inside `<lang>/<class>/`, and every directory directly inside `hostile/`,
  is a multi-file case: a small project whose root is that directory.

Scan each case on its own, with the case itself as the scan root. This matters for two reasons:

- Output paths then start inside the case. Under the repository root every fixture path would
  begin with `tests/`, and misuse rules scope test code out.
- One case's functions can never resolve calls made in another case.

The test harness maps reported paths back to fixture paths by prefixing the case path.

### Twins

Every vulnerable case has a **fixed twin**: the same application with the bug fixed the right way.
A single-file twin is `<name>_fixed.<ext>` next to the vulnerable file. A directory twin is
`<name>_fixed/`, holding the same files, and only the files that needed the fix differ. A few
**safe** cases look suspicious but are not vulnerable (for example MD5 used as a cache validator
with `usedforsecurity=False`).

### How the fixtures are written

- **One intended issue per vulnerable case.** Fixtures avoid unrelated issues: a SQL injection
  fixture has no debug mode, no literal secret and no HTML response. Each sink, source and misuse
  construct starts and ends on one line. A multi-line literal, such as an embedded PEM block, is
  located by its first line.
- **No hints in the code.** Fixture code has no comments saying where the bug is. The description
  lives in `expected.yaml` (`note`, `tags`).
- **Fixes the engine can recognise where possible:** bind parameters, argument vectors, sanitizer
  calls, safe loaders, a constant URL host, server-chosen file names, constant selection, a
  comprehension that keeps only the characters a value may hold (`c.isalnum()`, a few listed
  characters). Where the right fix is another guard (a host allowlist or a containment check), the
  twin is a known false positive (see below).
- **No test-like names** (`test_*`, `tests/`, `*.spec.*`, `fixtures/`, `examples/`) inside cases,
  except in the hostile case that is about them.
- **Clearly fake secrets only:** synthetic values written for the fixture, such as AWS-shaped
  keys with a random part of their own and the `EXAMPLE` suffix, placeholder PEM bodies, and
  literals that say "example". They have the shape of real secrets and the expectations treat
  them as real, so a secret rule must not skip a literal only because it contains the word
  "example". A vendor's own documented example credential is not reported under that vendor's
  credential names (`python/hardcoded-secret/documented_example_credentials.py`), so fixtures
  that expect a finding never use one. Placeholders are told apart by their shape
  (an empty default, `<api-token>` in help text), as `python/hardcoded-secret/env_placeholders.py`
  shows.
- **Interprocedural cases:** a source in a route handler, a helper or repository in another module,
  and the sink there. Class-based views (Django `View`, Flask `MethodView`, TypeScript classes with
  parameter properties). Callbacks registered by name (`urls.py`, `add_url_rule`, `make_server`,
  `router.get(path, handler)`). Route and custom decorators. Async handlers. A sanitizer on one
  path but not another (`tags: sanitizer-one-path`). A helper called with constant and with tainted
  input (`tags: context-sensitivity`).
- **String building:** f-strings, `%`, `str.format`, concatenation and template literals. Also bind
  parameters against string-built queries, `shell=True` against argument vectors, and a URL host
  against a path-only position (including a prefix that lacks the slash after the host).

## `expected.yaml`

```yaml
schema: 1
cases:
  <case path>:
    kind: vulnerable | fixed | safe | hostile
    languages: [python, javascript, typescript, tsx, vue, svelte]
    frameworks: [flask, express, ...]  # libraries the case uses (documentation only)
    tags: [interprocedural, async, bind-parameter, ...]  # techniques it exercises
    twin: <case path>          # the vulnerable or fixed partner
    mode: untrusted            # hostile cases: scan as `hunterkai audit`
    setup: [<step>, ...]       # hostile cases: steps to run in a temporary copy first
    generated: [<entry>, ...]  # hostile cases: expectations for files that setup creates
    note: <text>
files:
  <file path>:                 # relative to tests/fixtures, forward slashes
    case: <case path>
    scanned_path: <path>       # where setup moves the file, when it does (same form as the key)
    note: <text>
    findings:                  # [] for fixed twins, safe files and helper modules
      - class: <class id>
        claim: flow | misuse | fact
        sink: {line: <n>, text: <anchor>}
        source: {line: <n>, text: <anchor>, path: <file>, alt: {line: <n>, text: <anchor>}}
        expected_miss: true    # optional
        reason: <text>         # required with expected_miss
        scope: production | test  # optional: the scope it must be reported with
        note: <text>
    known_false_positives:     # optional
      - class: <class id>
        sink: {line: <n>, text: <anchor>}
        reason: <text>
    ledger: {status: <status>, reason: <reason>, rule: <rule>, skipped_dir: <path>}
    config: ignored-untrusted
    inline_ignores: [{line: <n>, text: <anchor>}]
```

### Fields

- **`files` lists every file** under `python/`, `js/` and `hostile/`, apart from this README, the
  hostile README and `hostile/.gitattributes`. A file with nothing to report has `findings: []`.
- **`sink`** is the finding's primary location: the sink call, store or JSX property of a flow, or
  the construct of a misuse. Lines are 1-based. For template files (`.html`, `.ejs`) and Vue or
  Svelte templates, the sink is the line of the raw-output construct.
- **`source`** is where attacker data enters a flow. That is a read of a source API (such as
  `request.args.get(...)`) or, for parameter sources such as FastAPI handler parameters, the
  parameter itself, on the `def` line.
  - `path` is given when the source is in another file of the case.
  - `alt` is a second acceptable line, where a spec pack could reasonably model the source either
    as a typed parameter or as a read of it.
- **`text`** is an anchor: the line must contain that exact text.
- **`claim`** follows `hunterkai_core::ClaimType`. `fact` marks a review pointer (an Assist-tier
  observation such as a missing authentication guard, or a cookie-authenticated route with no
  CSRF control in the scan), not a vulnerability claim. The harness counts the engine's Assist
  pointers as reported `fact` findings.
- **`expected_miss: true`** marks a real vulnerability that this version is not expected to report, and
  `reason` says why: a template file, a request-scoped object, database round trips, an
  EventEmitter or thread-pool hand-off, a `sh -c` argument vector, a file-path routing
  convention, a configuration-only rule HunterKai does not have, or an absent control that only route
  reasoning can find. These entries are the honest list of known gaps.
- **`scope`** is the scope the finding must be reported with: `test` for a finding the default
  views leave out (test, fixture or example code), `production` otherwise. It is checked only
  when it is given, as a check of its own.
- **`known_false_positives`** lists findings this version is expected to report although the code
  is safe. Most are fixed twins whose fix is a guard: HunterKai lists guards on the witness, but in
  this version most checks do not clear a flow. Among those that do are a test for membership in a
  list of constants and, for some classes, a comprehension that keeps only certain characters.
- **`ledger`, `config` and `inline_ignores`** describe coverage-ledger rows (mostly in hostile
  cases):
  - `status` is a `FileStatus` tag (`analysed`, `partial`, `skipped`, `not-analysed`), and a list
    means any of them;
  - `reason` is a `PartialReason`;
  - `rule` is a `SkipRule` id, checked when the status is `skipped`, and a list means any of them;
  - `skipped_dir` means the file has no row of its own and is counted under a skipped-directory row
    for that directory or another directory on its path. Like every path the engine reports, it is
    relative to the case root;
  - `config` is the expected `ConfigRow` state;
  - `inline_ignores` are in-tree ignore comments that untrusted mode must ignore and list.
- **`generated`** entries describe files that a case's `setup` steps create. `path` is relative to
  the case root. `bytes` is the exact size the recipe produces, `copy_of` names the file a `copy`
  step duplicates (its findings are the same as the original's), and `ledger`, `findings` and
  `note` mean what they mean under `files`.

### Matching rules

1. **Check the anchors first.** For every `sink`, `source`, `alt` and known false positive, the
   line must contain `text`. If it does not, a fixture was edited without updating
   `expected.yaml`. Fail with that message rather than report a missed finding.
2. **Report every expected finding** that has no `expected_miss`: a reported finding in the same
   file, with the same `class`, whose primary location starts on `sink.line`. A call that spans
   several lines starts on the line of its callee. Several reported findings may match one entry,
   for example one per root cause.
3. **Check the source.** At least one reported finding matched in step 2 must name a source on
   `source.line` (in `source.path` when given), or on `alt.line`.
4. **Report nothing else.** Every reported finding must match an expected finding (an
   `expected_miss` one included) or a known false positive of its file. Anything else fails: a
   finding on a fixed twin or a safe file, or an extra finding on a vulnerable file, such as the
   constant call in a `context-sensitivity` case.
5. **Report improvements.** An `expected_miss` finding that is reported, or a known false positive
   that is not, is an improvement, not a failure. The harness should say so, so that the entry can
   be updated.
6. **Check the scope.** An expected finding with a `scope` must have a matching reported finding
   in that scope. A finding is in test scope when its location is, or when its source is in test
   code, as the engine's test scope decides (`docs/engine-design.md`, section 1).
7. **Leave tiers out.** Tiers are not part of these expectations. Design invariants such as "XSS
   is never above Plausible" and "a misuse finding is `misuse present`, or Plausible when its
   context or a rule held for review keeps it there" are tested separately.

### Setup steps (hostile cases)

Run them in a temporary copy of the case, never in the repository:

- `rename {from, to}`: rename a path. This restores `node_modules`, which the repository's
  `.gitignore` ignores.
- `generate-bundle {recipe}`: build the file a recipe describes (see `hostile/README.md`).
- `symlink {path, target, platform: unix}` and `copy {from, to, platform: unix}`: create what git
  cannot store portably. Skip them on other platforms. The checks of the files a skipped step
  would create are not run there, and the baseline keeps the lines it recorded for them, so a
  run or a recording on another platform neither retires nor drops them.

## Adding a case

1. Write the vulnerable file or directory and its fixed twin under the class directory. Keep it
   small, realistic and free of hints. Use a framework and API that every project using that
   library would recognise.
2. Add the case to `cases` and every file to `files`, with anchors that are unique on their line.
3. Mark anything this version cannot report as `expected_miss` with a reason, and anything it wrongly
   reports as a known false positive. Never tune the engine to one fixture; fix the general cause
   (AGENTS.md rule 1).
