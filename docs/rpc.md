# Engine RPC contract

This document is the contract between the `hunterkai` npm CLI (`packages/hunterkai`) and the Rust
engine (`hunterkai-engine`). The CLI starts the engine as a child process and talks to it with
JSON-RPC 2.0 over the child's standard input and output. The engine also has an offline one-shot
form for CI that needs no CLI.

The record shapes are the `serde` serializations of the types in `crates/hunterkai-core/src`. The
CLI mirrors them in `packages/hunterkai/src/types.ts`. If this document and `hunterkai-core`
disagree, `hunterkai-core` wins: fix this document and the TypeScript mirror together.

Contract version: the engine and the CLI both send `hunterkai_core::SCHEMA_VERSION` (`"0.1"`
today). While the version starts with `0.`, the two sides must match exactly.

## 1. Transport

- **Command.** `hunterkai-engine serve`. No other arguments.
- **Framing.** One JSON-RPC 2.0 message per line: UTF-8 JSON text terminated by `\n` (LF). A
  message never contains a raw newline, because JSON escapes newlines inside strings. The engine
  writes `\n` only; it accepts `\r\n` on input.
- **Directions.** The client sends requests on the engine's stdin. The engine sends responses and
  notifications on stdout. The engine never sends requests to the client.
- **No batches.** A line that holds a JSON array gets one error response (`-32600`, `id: null`).
- **stdout is for protocol messages only.** Diagnostics go to stderr as plain text. The client keeps
  the last few kilobytes of stderr to explain a crash, and redacts it before showing it.
- **Size.** A line the engine writes is at most 64 MiB. The client treats a longer line as a
  protocol error and stops the engine. Request lines from the client are at most 1 MiB.
- **Ids.** The client sends positive integer ids, unique per connection. The engine echoes the id
  of each request exactly once, in a response with either `result` or `error`.
- **Order.** The engine may handle requests one at a time, in arrival order. A client must not
  assume more. The `progress` notifications of a scan arrive before that scan's response.

### 1.1 Lifecycle

1. The client starts the engine with a minimal environment (section 6) and a working directory
   outside any scanned tree.
2. The first request is `initialize`. Before it, every other method returns `not_initialized`.
3. The client sends any number of requests.
4. The client sends `shutdown`. The engine answers `null`, flushes stdout and exits with status 0.
   If stdin reaches end of file without a `shutdown`, the engine also exits with status 0, and it
   abandons a running scan to do so: a client that was killed leaves no engine behind. Requests that it
   has read but not answered by then stay unanswered, `shutdown` included. So a client keeps stdin open
   until it has read the last answer it needs.

The client treats an engine that exits with requests pending as crashed. It may start a new engine
and send `initialize` again; it gives up after 3 restarts in one CLI command or MCP session. The
engine keeps every finished scan in the state directory, so a restarted engine can still answer
`findings`, `explain`, `coverage`, `slice`, `report` and the graph queries (`expand`, `callers`,
`guards`, `list_validated`) for an earlier `scan_id`. The same holds for `inventory` and
`policy_draft`.

### 1.2 Errors

Errors use the JSON-RPC 2.0 error object. `message` is engine-written English. `data.kind` is a
stable machine-readable name.

| Code | `data.kind` | Meaning |
|---|---|---|
| -32700 | `parse_error` | The line is not valid JSON (`id` is `null`) |
| -32600 | `invalid_request` | Not a JSON-RPC 2.0 request object, or a batch |
| -32601 | `method_not_found` | Unknown method |
| -32602 | `invalid_params` | Missing or malformed parameters |
| -32603 | `internal_error` | An engine bug; the engine keeps serving if it can |
| -32001 | `not_initialized` | A request other than `initialize` came first |
| -32002 | `unknown_scan` | No scan with this `scan_id` in the state directory |
| -32003 | `unknown_finding` | No finding with this id in the scan |
| -32004 | `scan_failed` | The scan could not run (root missing or not a directory, state directory inside the root, scan lock held) |
| -32005 | `output_failed` | The report could not be written to `output` |
| -32006 | `shutting_down` | A request arrived after `shutdown` |
| -32007 | `not_applicable` | The method does not apply to this finding or node (for example `slice` on a misuse finding), the scan was recorded without the data it needs, or a stage of the scan failed, so no record is taken from it (`write_baseline`, `policy_draft`) |
| -32008 | `unknown_node` | No node, or no function, with this id in the scan's graph (`expand`, `callers`, `guards`) |
| -32009 | `record_failed` | A review record could not be written or removed (a read-only directory, a file or a symbolic link where `.hunterkai/` or its `dismissals/` directory should be) |

```json
{"jsonrpc":"2.0","id":7,"error":{"code":-32002,"message":"no scan with id 20261229T100000Z-1f3a5c7e","data":{"kind":"unknown_scan"}}}
```

## 2. Shared shapes

| Name | Shape |
|---|---|
| `Finding` | `hunterkai_core::record::Finding` |
| `CoverageLedger` | `hunterkai_core::ledger::CoverageLedger` |
| `FileTotals` | `hunterkai_core::ledger::FileTotals` |
| `CandidateTotals` | `hunterkai_core::ledger::CandidateTotals`: `{ "total": n, "by_tier": [[tier, n], ...] }` |
| `ClaimAtom` | `hunterkai_core::atoms::ClaimAtom`, tagged by `"atom"` |
| `ScanConfig` | `hunterkai_core::config::ScanConfig` |
| `Tier` | kebab-case tier name: `validated`, `validated-policy`, `misuse-present`, `candidate`, `agent-observed`, `plausible`, `assist`, `unresolved`, `suppressed` (`confirmed` exists in the type but is never sent) |
| `Disposition` | `open`, `refuted_with_engine_certificate`, `human_dismissed`, `baselined` |
| `ScanId` | Opaque string matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` |
| `FindingRef` | A display id (`HK-` followed by 4 to 9 digits, for example `HK-0001`) or an occurrence id (`hk1-` followed by 24 hex characters) |
| `NodeId` | A node of the scan's graph: a JSON integer from 1 to 4294967295, numbered across the whole scan (`slice` lists the nodes of one finding) |
| `FunctionId` | A function of the scan's call graph: a JSON integer from 1 to 4294967295 (`expand` and `callers` name them) |
| `Place` | `{"path": "app/db.py", "line": 7, "col": 5}`: a repository path (raw, secrets masked) and a 1-based line and column (0 when unknown) |
| `PolicySummary` | `hunterkai_core::inventory::PolicySummary`: a route policy's `state` (`none`, `ignored-untrusted`, `invalid`, `draft`, `unaccepted`, `changed`, `accepted`), `source`, `hash`, `rules`, `violations`, `accepted_by`, `accepted_at` and `detail` |
| `RouteId` | A route of a scan's inventory: `rt1-` followed by 16 hex characters |

Rules for every shape:

- A field the Rust type skips when empty or `None` (`skip_serializing_if`) is absent, not `null`.
- Counts and sizes are JSON integers.
- Repository text inside records (`path`, `symbol`, `snippet`) is raw data with secrets already
  masked. Whoever displays it escapes it first. Fields named `text` or `content` are rendered by
  the engine and are already escaped for their format.
- `by_tier` lists tiers in rank order (strongest first) and leaves out zero counts.
- The client ignores fields it does not know, so the engine may add fields without a version bump.
  Removing or renaming a field, or changing its meaning, needs a new `SCHEMA_VERSION`.
- The engine may also add a `blocking_cause` without a version bump. A client that does not know
  one keeps the finding with its `tier`, and shows the cause by its name.

A `Finding`, as `hunterkai-core` serializes it:

```json
{
  "id": "HK-0002",
  "occurrence_id": "hk1-6b1f0c2a9d8e7f6a5b4c3d2e",
  "rule_id": "py.sql-injection",
  "class": "sql-injection",
  "cwe": [89],
  "severity": "critical",
  "claim_type": "flow",
  "tier": "candidate",
  "edge_tier": "strict",
  "title": "SQL injection: request data reaches a query",
  "message": "Data from an HTTP request parameter reaches the query text of `execute`.",
  "location": {
    "path": "app/views.py",
    "span": {"start_byte": 812, "end_byte": 836, "start_line": 31, "start_col": 5, "end_line": 31, "end_col": 29},
    "symbol": "app.views.search",
    "snippet": "cur.execute(query)"
  },
  "source": {
    "path": "app/views.py",
    "span": {"start_byte": 402, "end_byte": 422, "start_line": 18, "start_col": 12, "end_line": 18, "end_col": 32},
    "symbol": "app.views.search"
  },
  "witness": [
    {"kind": "source", "location": {"path": "app/views.py", "span": {"start_byte": 402, "end_byte": 422, "start_line": 18, "start_col": 12, "end_line": 18, "end_col": 32}}, "note": "HTTP request parameter", "edge": "strict"},
    {"kind": "sink", "location": {"path": "app/views.py", "span": {"start_byte": 812, "end_byte": 836, "start_line": 31, "start_col": 5, "end_line": 31, "end_col": 29}}, "note": "argument 0 of `execute`", "edge": "strict"}
  ],
  "atoms": [
    {"id": "py.flask.request.args", "role": "source", "origin": "builtin"},
    {"id": "py.sqlite3.cursor.execute", "role": "sink", "origin": "builtin"}
  ],
  "cone_signature": "cone1-0a1b2c3d4e5f60718293a4b5",
  "region_complete": true,
  "path_condition": "unchecked",
  "attempt": "not_attempted",
  "disposition": "open",
  "alt_witnesses": 0,
  "fix_note": "sql-injection",
  "precision": "unmeasured"
}
```

`other_sources` (optional, flows only) lists the places besides `source` whose data reaches the same
statement, sorted, at most 8, so there may be more. It can list more places than `alt_witnesses` counts.

Note the mixed casing, which follows `hunterkai-core`: tiers, classes, edge tiers and atom roles are
kebab-case; `attempt` and `disposition` values are snake_case; `severity` is lowercase.

- **Lines and columns** start at 1. Columns count bytes; SARIF counts characters.
- `guards_on_chop` and `sanitizers_on_chop` (optional, flows only): the checks and the sanitizers the
  engine saw between the source and the sink, as text, at most 32 of each. Absent when there are none.
  An entry does not mean that the finding is protected: `sanitizers_on_chop` names every sanitizer
  model there, also one that protects against another class, and the dangerous call itself when it is
  one.

### Reserved format fields

The published output formats keep their names and values once released, so the fields that
later features fill exist now, with the names and values they will keep. Every value below is read by the engine and by the CLI's schemas; a value
marked **reserved** is one nothing writes yet. All of it is additive: no `SCHEMA_VERSION` change.
Where each field means what, and why, is in `docs/engine-design.md`, section 12.

| Field | Where | Values |
|---|---|---|
| `languages` | the ledger (`coverage`, `ledger` of the JSON report, `coverage.json`), and the SARIF run property `hk.languages` | rows `{"language", "band", "files"}`, one per language with analysed or partial files, sorted by `language`; `band` is `deep`, or reserved `table` or `preview` |
| `derivation` | `summary` of a `scan` result, `scan.json`, `meta` of the JSON report, the SARIF run property `hk.derivation`, a verify bundle | `cold`, or reserved `warm` |
| `occurrence_scheme` | `summary` of a `scan` result, `scan.json`, `meta` of the JSON report, the SARIF run property `hk.occurrence_scheme` | `v2`: a flow's occurrence id rests on its sink and its root source atom, never on the source site its witness starts at. A callback without a name of its own enters the id of a flow with what names it where it is written, such as the path of its route, and never with its position in the file. A stored run or report that names none has `v1` ids, which also hashed that site |
| `what` of a `not-analysed` file row | the ledger's file rows | `Go: no profile`, `Java: no profile`, `PHP: no profile`, `C#: no profile`, `Kotlin: no profile`, `Ruby: no profile` (and the older `template`, `infrastructure as code`, `dependency lockfile`) |
| `origin` of an atom | `atoms` of a finding | `builtin`, `user`, `heuristic`, and reserved `drafted`, `proposed`, `witnessed` |
| `provenance` of an atom | `atoms` of a finding, beside `origin` | an object with the optional strings `model`, `prompt_hash`, `run_id`, `docs_url`; absent for built-in atoms |
| `blocking_cause` | a finding, a bundle candidate | the earlier causes, `judge-unconfirmed` and `judge-objection` (a judge's outcome, section 3.7), `configured-setting` (the pattern applies only when a setting of the application switches it on), `assumed-safe-use` (the code suggests a harmless use that HunterKai could not confirm), `held-rule` (the finding's rule is held for review, for all its findings or for those that pass through several functions, `docs/engine-design.md`, section 6), and reserved `unreviewed-atom`, `proposed-atom`, `preview-language` |
| `state-version` | a file in the state directory (not a message) | a positive whole number in decimal and a newline: `1` |

- **Language bands.** `languages` is absent when the scan analysed no file. `language` is the file
  kind's name: `python`, `javascript`, `typescript`, `tsx`, `vue` or `svelte`. `files` counts the files
  of that kind whose status is `analysed` or `partial`. `deep` means the whole pipeline ran;
  `table` and `preview` are not produced yet.
- **Planned languages.** A file with a planned language's extension (`go`; `java`; `php`,
  `phtml`; `cs`; `kt`, `kts`; `rb`, compared ASCII case-insensitively) that the universe skipped as
  an unsupported language is a file row with `status: "not-analysed"` and the `what` above. A
  file skipped for another reason keeps that reason.
- **The cap.** A finding that rests on an atom whose origin is `drafted`, `proposed` or
  `witnessed`, or that lies in a file of a `preview` language, is capped at `plausible`, with the
  blocking cause `unreviewed-atom` (`drafted`, `witnessed`), `proposed-atom` (`proposed`) or
  `preview-language`. The tier of a finding never rises above what its atoms support.
- **Provenance** values are text. `docs_url` is never fetched (the engine makes no network call of
  its own), and each string is escaped like every other string of a record.
- **State version.** The engine reads the `state-version` file when it opens the state directory
  (`initialize`, and every one-shot command). A newer version, or a file that is not a version, is
  refused: `initialize` fails with `invalid_params` and a message that begins "the state directory
  cannot be used", and a one-shot command exits with status 3. A missing file means version 1.

```json
{"id": "py.lib.send", "role": "sink", "origin": "drafted", "provenance": {"model": "a-model", "prompt_hash": "blake3-0123", "run_id": "run-7", "docs_url": "https://docs.example.org/client#send"}}
```

## 3. Methods

### 3.1 `initialize`

Params:

```json
{
  "schema": "0.1",
  "client": {"name": "hunterkai", "version": "0.1.0"},
  "state_dir": "/home/me/.local/state/hunterkai"
}
```

- `state_dir`: absolute path of the directory where the engine keeps runs, caches and journals.
  It lies outside every scanned tree; the engine creates it if needed. The engine reads the
  directory's `state-version` file first (see "Reserved format fields"): a directory written by
  a newer HunterKai is refused with `invalid_params`.

Result:

```json
{
  "schema": "0.1",
  "engine": {"name": "hunterkai-engine", "version": "0.1.0"},
  "methods": ["initialize", "scan", "findings", "explain", "coverage", "slice", "submit_claims", "report", "expand", "callers", "guards", "list_validated", "dismiss", "remove_dismissal", "list_dismissals", "write_baseline", "read_baseline", "bundle", "verify", "inventory", "policy_draft", "policy_check", "shutdown"]
}
```

- The engine answers `invalid_params` when it does not speak the client's `schema`. The client
  stops an engine whose `schema` differs from its own.
- `methods` lists the methods this engine implements; the client reports a missing one as "not
  available in this engine version" instead of calling it.
- A second `initialize` on the same connection returns `invalid_request`.

### 3.2 `scan`

Runs one scan to completion and returns its summary. Progress arrives as notifications (3.10).

Params:

```json
{
  "root": "/home/me/src/project",
  "config": {"mode": "offline", "trusted": false}
}
```

- `root`: absolute, canonical path of the directory to scan.
- `git` (optional): the absolute path of the Git program the file universe's Git listing may run
  (a file named `git`, `git.exe` on Windows, outside the repository around `root`, every `node_modules`
  folder and every Python virtual environment; a relative path is `invalid_params`). Without it the
  engine takes the first `git` in an absolute directory of its own search path, which the CLI's minimal
  engine environment keeps to the system directories: so the CLI names the Git it finds on the user's
  search path in every `scan` and `verify`.
  Without a usable Git the walk lists the universe alone and the ledger says why
  (`universe:git:git-not-found`).
- `config`: a `ScanConfig` in which every field is optional. A missing field takes its value from
  `ScanConfig::default()`: `mode` `"offline"`, `trusted` `false`, `max_file_bytes` 2097152,
  `threads` `null`, `excludes` `[]`, `include_vendored` `false`, `max_memory_mib` 1024,
  `max_depth` 512, `policy_file` absent.
- `policy_file` (optional): the absolute path of a route policy kept outside the scanned tree,
  with its acceptance record beside it (`docs/engine-design.md`, section 11). It is read in
  untrusted scans too, since the tree cannot write it; a path inside the tree counts as an
  in-tree file. A relative path is `invalid_params`.
- `max_memory_mib` is the memory cap of each analysis worker process (at least 256), enforced by
  the operating system where it can be; the ledger's `worker-memory-cap` layer row says whether
  it was. A file whose worker reaches the cap gets a `capped` row.
- `threads` (1 to 64) is the number of analysis worker processes and also the number of threads
  the engine shares its own work out over: the parts of the flow analysis that can be shared out
  (binding's tables, call resolution, and the searches and chops of the witnesses), the records,
  the slices and the reports. With `null` the two differ. The engine uses a thread for every core,
  and starts as many workers as the amount of source keeps busy, at most one for every core: one
  for each MiB up to four, and above 16 MiB one for every 4 MiB. When a file crashes its worker or
  hangs, or files are slow, it goes on with up to a worker for every core
  (`docs/engine-design.md`, sections 1 and 13).
  Findings, the coverage ledger and the other deterministic records are byte-identical at every
  thread count.
- `max_source_bytes` (default 314572800, 300 MiB, at least 1) and `max_program_values` (default
  `null`, which takes the flow analysis's own budget of 12000000 values; 1 to 1073741824) are the
  scan's memory budgets (`docs/engine-design.md`, section 13); a value out of range is
  `invalid_params`. The files to analyse go to the workers in path order while their sizes fit
  in `max_source_bytes`: a file that does not fit is not analysed and gets a `capped` row whose
  `stage` is `parse` and whose `bound` names `max_source_bytes` (a later, smaller file may still
  fit). Modules join the flow analysis in path order while their values fit in
  `max_program_values`: the file of a module left out gets a `capped` row whose `stage` is
  `binding` and whose `bound` names `max_program_values`, in place of its `analysed` or `partial`
  row (its misuse and secret findings stay; the flow analysis never sees its code). Neither
  budget depends on the thread count.
- `trusted: true` honours the in-tree dismissals (`.hunterkai/dismissals/<occurrence id>.json`),
  baseline (`.hunterkai/baseline.json`) and inline ignore markers, each only while the finding's
  cone signature is unchanged. With `false`, nothing in the tree is applied, and each in-tree item
  the engine finds is a ledger `config` row with state `ignored-untrusted`. A dismissal or
  baseline entry written while its finding was in test scope (`"scope": "test"`) holds only while
  the finding stays in test scope.
- `config` row states: `honoured`, `ignored-untrusted`, `ignored-invalid`, `ignored-capped`,
  `ignored-unsupported` (an in-tree file this version never reads, such as settings or spec
  packs, even when trusted) and `lapsed-cone-changed` (a dismissal whose finding's evidence
  changed; the finding is open again). A dismissal or baseline entry written while its finding
  was in test scope lapses with `lapsed-scope-changed` once the finding is in production scope;
  the finding is open again. An inline ignore marker's row is named `<path>:<line>`.
  A route policy and its acceptance record also take `ignored-unaccepted` (a draft, or not
  accepted, or changed since it was accepted), `lapsed-policy-changed` (an acceptance record
  whose policy changed) and `ignored-overridden` (an in-tree policy while `policy_file` names
  one outside the tree).
- `mode` records who will judge candidates (`offline`, `byok` or `agent`). The engine never calls a
  model itself.
- The engine fails the scan with `scan_failed` when `root` does not exist, is not a directory, or
  contains the state directory, when an exclude pattern is invalid, when another scan of the same
  tree holds the scan lock, or when the run state cannot be written.
- `diff` (optional) makes the scan a **diff scan** (`engine-design.md`, section 10): the whole
  tree is analysed, and the run's reports list only the findings that the change set touches, or
  that are new since the base results.

  ```json
  {"base": "origin/main", "git": "/usr/bin/git", "base_results": "/home/me/ci/base-report.json"}
  ```

  - Exactly one of `base` and `changed_files`. `base`: a Git revision, 1 to 256 characters, not
    starting with `-`, with no whitespace or control characters. The change set is taken against
    the merge base of `base` and `HEAD`; Git is never asked to fetch. `changed_files`: the
    absolute path of a file listing changed paths relative to `root`, one per line (or separated
    by NUL), each counted as changed in whole. A line may hold a name in quotes as Git writes it. The
    list is UTF-8, or UTF-16 with a byte-order mark.
  - `git` (optional, only with `base`): the absolute path of the Git program; it must be a file
    outside the repository around `root`, every `node_modules` folder and every Python virtual
    environment. Without it the engine takes the first `git` in an absolute directory of its own search
    path. Git runs with a scrubbed environment and only reads refs and objects. In an untrusted scan Git
    is started only when nothing in the repository's `.git` leads elsewhere (`engine-design.md`, Git
    safety).
  - `base_results` (optional): the absolute path of the JSON report (`format: "json"`) of a scan
    of the base. When it lists every finding of the base, a finding whose occurrence id it does
    not hold is new. A finding it holds counts as new only when more is wrong with it now: the base
    results list it in test scope and it is in production scope now, or list it only as Plausible and
    nothing in its evidence keeps it there any more, or do not list a place that its data comes from.
    Its `meta.occurrence_scheme` must be this engine's (`v2`): ids of another scheme, or of a report
    that names none, cannot be compared, so such base results are `incomplete`.
  - A malformed `diff` is `invalid_params`. A change set that cannot be read (no Git, not a Git
    work tree, an untrusted repository whose `.git` leads elsewhere, a base that is not in the
    local history, a list that cannot be read or names no file of the scan, a bound reached) does
    not fail the scan: every finding is selected and counts as new, and the summary, every report
    and the coverage ledger say why.

Result:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "summary": {
    "schema": "0.1",
    "engine_version": "0.1.0",
    "mode": "offline",
    "trusted": false,
    "universe": "git",
    "derivation": "cold",
    "occurrence_scheme": "v2",
    "source_files": 1214,
    "files": {"universe": 1250, "analysed": 1180, "partial": 24, "crashed": 0, "capped": 0, "skipped": 30, "not_analysed": 6, "skipped_dir_files": 10},
    "findings": {"total": 4, "by_tier": [["misuse-present", 1], ["candidate", 2], ["plausible", 1]]},
    "candidates": {"total": 3, "by_tier": [["candidate", 2], ["plausible", 1]]},
    "wall_ms": 4210,
    "test_scope": {"total": 1, "by_tier": [["plausible", 1]]},
    "review": {"dismissed": 0, "baselined": 0, "lapsed": 0}
  }
}
```

- `findings`: every finding record of the scan, counted by tier, test scope included.
- `test_scope`: the findings in test scope (section 3.3), counted by tier. The default views
  leave them out.
- `review`: what the in-tree review records did in a trusted scan: `dismissed` (findings a
  dismissal or an inline ignore marker covers), `baselined`, and `lapsed` (dismissals and baseline
  entries whose finding's cone signature changed, so the finding is open again; each is a ledger
  `config` row in state `lapsed-cone-changed`). All 0 in an untrusted scan. `lapsed` also counts
  records written while their finding was in test scope whose finding is in production scope
  now (rows in state `lapsed-scope-changed`).
- `candidates`: the ledger's `candidates` totals (flow candidates, each in exactly one state).
- `files`: the ledger's `totals`.
- `universe`: `git` or `filesystem` (section 3.5: `git` when Git's listing guided the walk).
- `derivation`: how the results were derived: `cold` for every scan today (`warm` is reserved for a
  later cache).
- `occurrence_scheme`: the scheme of the run's occurrence ids, `v2`.
- `source_files` (optional): the Python and JavaScript/TypeScript files found, analysed or not. 0
  means that there was no program to check. Absent in a summary an earlier engine wrote.
- `failures` (optional): one sentence for each stage of the scan that failed and left findings out:
  the analysis workers stopped before every file was analysed, the analysis crashed on more source
  files than it finished, the imports between modules could not be resolved, the settings that
  findings depend on were not all looked up in the other files, the search for data flows failed, or
  the route inventory failed. Engine text. Absent when none failed. The counts of such a scan are not
  complete, so a client must not show or use them as a clean result. What a scan leaves out by design
  (a language or framework without support, a work bound, a single file) is no failure.
- `notices` (optional): sentences a client shows beside the counts, which would mislead without
  them: those of `failures`, that request data entering through a web framework without a model is
  not followed, or that some findings outside test scope are only `plausible` because their rules
  are held for review (the sentence names the rules, their counts and the command that lists them, and
  which of them are held only for findings that pass through several functions; in a diff scan it counts
  the selected findings only). Engine text. Absent when there are none. The text and Markdown reports
  print them too; the command prints them on standard error when the report goes to a file or is JSON or
  SARIF.
- `sinks_without_witness`: the sinks reached by taint whose (sink, class) group got no witness,
  so no finding: the ledger's `sinks_without_witness` rows (3.5). Absent when there are none.
- `diff`: present for a diff scan only.

  ```json
  {
    "source": "git",
    "base": "origin/main",
    "base_commit": "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d",
    "state": "applied",
    "changed_files": 3,
    "whole_files": 1,
    "changed_lines": 14,
    "unmatched_entries": 0,
    "invalid_entries": 0,
    "base_results": {"state": "read", "findings": 41},
    "selected": {"total": 2, "by_tier": [["candidate", 2]]},
    "new": {"total": 1, "by_tier": [["candidate", 1]]}
  }
  ```

  - `source`: `git` or `changed-files`. `base` (the revision as given; user text, escape it) is
    set for `git`, and `base_commit` (the merge base) when the change set was read.
  - `state`: `applied`, or `base-unavailable` with a `reason` (engine text that may quote the
    base and Git's own message; escape it). With `base-unavailable` every finding is selected
    and counts as new.
  - `changed_files`: files of the scan that changed; `whole_files` of them changed in whole
    (added, listed, or not comparable), and the others hold `changed_lines` changed lines.
    `unmatched_entries` and `invalid_entries` count list entries that name no file of the scan
    or are not relative paths inside it.
  - `skipped_changes` (optional): the changed source files the scan left out, and the source files in a
    folder that the change makes a virtual environment. `files` is how many,
    `ignored` how many of them an ignore rule of the repository matches, and `named` holds at most
    100, the ignored ones first, each `{"path", "status", "rule"?, "files"?}`; `files` of an entry
    counts the changed source files of a folder left out as a whole. Absent when there are none.
    Paths are repository text: escape them.
  - `base_results.state`: `not-given`, `read`, `incomplete` (they do not list every finding of
    the base: a finding they hold existed before, and none is called new from them) or
    `unreadable`, with a `reason` for the last two. Base results whose ids follow another
    scheme are `incomplete` too, and the reason says so.
  - `selected`: the findings the reports list, by tier. `new`: those of them that count as new, because
    the base results do not hold them or more is wrong with them than those say; the CI gate counts only
    these. In the JSON report, an entry of `diff.selected` says so with `plausible_in_base` (the base
    results hold the finding only as Plausible, and nothing in its evidence keeps it there any more) and
    `new_places` (the places that open a new way into it: with base results those they do not list,
    otherwise those whose data comes in through changed code).

### 3.3 `findings`

Params (every field but `scan_id` optional):

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "tiers": ["candidate"], "dispositions": ["open"], "offset": 0, "limit": 100, "include_tests": false}
```

- `tiers`: keep only these tiers (default: every tier).
- `dispositions`: keep only these dispositions (default: every disposition).
- `offset`: default 0. `limit`: default 100, at most 1000. `limit: 0` returns only `total`.
- `include_tests` (default `false`): also return findings in test scope. A finding is in test
  scope (`"scope": "test"` on the record; production findings carry no `scope`) when every file it
  names (its location, its source and each listed witness step) lies in conventional test,
  fixture or example code: a directory named `test`, `tests`, `__tests__`, `spec`, `specs`,
  `fixtures`, `__fixtures__`, `testdata`, `test-data`, `test_data`, `example` or `examples`, or a file
  named `test_*.py`,
  `*_test.py`, `conftest.py`, `tests.py`, or with a `.test.` or `.spec.` part, compared ASCII
  case-insensitively, and no production module imports the file or names it in a string; or,
  when every import is known, when its location (a flow's sink) lies in such a file, or its
  source does and the file is a test module or lies in a test or fixture directory (an
  `example` or `examples` directory alone does not count). The rule reads paths, resolved
  imports and module names written in the code only; no file in the tree, trusted or not,
  changes it (`docs/engine-design.md`, section 1).
- `scope` (optional): `all` (the default), `selected` (the findings a diff scan selected) or
  `new` (the selected findings that count as new, section 3.2). For a full scan all three
  are every finding. The CLI's `--fail-on` asks for `scope: "new"` with `dispositions: ["open"]`,
  so baselined, dismissed and refuted findings never fail a run, and without `include_tests` it
  leaves findings in test scope out too.

Result:

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "total": 2, "offset": 0, "findings": [{"id": "HK-0002", "...": "a Finding"}], "tests_hidden": 0}
```

- `total`: how many findings match the filters, before `offset` and `limit`.
- `tests_hidden`: how many findings that match the other filters were left out because they are
  in test scope (0 with `include_tests`).
- `findings`: in report order, which is the order of the display ids.

### 3.4 `explain`

Params: `id` plus exactly one of `scan_id` and `root`. With `root`, the engine uses the latest
completed scan of that root in the state directory. `full` and `details` (optional, default
`false`) add to the text.

```json
{"id": "HK-0002", "scan_id": "20261229T100000Z-1f3a5c7e"}
```

Result:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "finding": {"id": "HK-0002", "...": "a Finding"},
  "text": "HK-0002  SQL injection: request data reaches a query\n  tier: candidate, not yet judged\n  ..."
}
```

- `text`: the finding, its tier and what the tier means (for Plausible, the first blocking cause),
  what is wrong, the evidence chain, the sanitizers and checks found, and how to fix it. Of the
  sanitizers near the path it names only those that protect against the class of the finding, by the
  function the code calls and its place. `full` adds the rest of the fix note; `details` adds the spec
  atoms, the call edges, the region, the ids and the engine's message. Plain text, lines separated by
  `\n`, no terminal escape sequences, every repository string escaped.

### 3.5 `coverage`

Params:

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "files": false, "max_chars": 8000}
```

- `files` (default `false`): include the per-file rows.
- `max_chars` (default 8000): cap on `text`.

Result:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "engine_version": "0.1.0",
  "ledger": {
    "schema": "0.1",
    "universe": "git",
    "files": [],
    "skipped_dirs": [],
    "totals": {"universe": 1250, "analysed": 1180, "partial": 24, "crashed": 0, "capped": 0, "skipped": 30, "not_analysed": 6, "skipped_dir_files": 10},
    "languages": [{"language": "javascript", "band": "deep", "files": 310}, {"language": "python", "band": "deep", "files": 894}],
    "config": [{"path": ".hunterkai/baseline.json", "state": "ignored-untrusted"}],
    "frameworks": [{"name": "flask", "family": "python", "modelled": true}],
    "call_sites": {"strict": 5120, "wide": 310, "weak": 12, "unknown": 840},
    "unmodelled_calls": [{"callee": "somelib.client.send", "family": "python", "tainted_calls": 3}],
    "layers": [{"name": "taint", "state": "ran", "wall_ms": 830, "work": 120044}],
    "classes": [{"class": "sql-injection", "state": "enabled", "statement": "Query text of the modelled database drivers."}],
    "candidates": {"total": 3, "by_tier": [["candidate", 2], ["plausible", 1]]}
  },
  "files_omitted": 1240,
  "dirs_omitted": 1,
  "text": "analysed 1,204 of 1,250 files; 46 not fully analysed ...",
  "truncated": false
}
```

- `engine_version`: the version of the engine that made the scan. A stored scan can be older than
  the engine that answers.
- `policy_hash` (optional): the hash of the accepted route policy the scan checked the routes
  against, the same value as `policy.hash` of `inventory` (3.22). Absent when no accepted policy was
  in force; the scan then has no finding of a policy.
- `failures` (optional): what failed in the scan, as in the scan summary (3.2). Absent when nothing
  did.
- With `files: false`, `ledger.files` and `ledger.skipped_dirs` are empty and `files_omitted` and
  `dirs_omitted` count the rows left out; `ledger.totals` is always complete. With `files: true`
  both counts are 0.
- `universe`: `git` when the scan root is the top of a Git working tree and Git listed the
  paths of its index (`git ls-files --cached`, run on a copy of the index in a repository of the
  engine's own, so that Git reads nothing of the scanned tree); the walk then never lists a
  directory it skips as a whole that holds no tracked path and that Git would list no untracked
  file in either: the repository's `.git`, or a directory the ignore files (as the walk reads
  them) ignore as a whole, such as installed dependencies or build output. A skipped directory
  the ignore files do not ignore, or one inside another repository found in the tree, is counted.
  `filesystem` when the walk ran alone. In a `git` universe no ignore rule applies to a file the
  index lists. When the walk ran alone, a trusted scan applies the ignore rules to every file, and
  an untrusted one only to files that are not source code. The rows depend on the tree, its ignore
  files, its index and `trusted` only.
- A skipped-directory row is `{"path", "rule", "files"}`; in a `git` universe a directory that
  holds no file of the repository also has `"uncounted": true` and `"files": 0`: its files were
  not counted, and are in no total. For example
  `{"path": "node_modules", "rule": "vendored", "files": 0, "uncounted": true}`.
- The `layers` say how the universe was listed: `universe:git` (`ran`, `work` = the index
  entries Git listed) and `universe:uncounted-directories` (`ran`, `work` = the directories not
  counted), or one `universe:git:<reason>` row when the walk ran alone: `skipped` for
  `no-repository`, `repository-elsewhere` (the root's `.git` is a file or a link) and
  `turned-off`; `unavailable` for `unsupported-repository` (the repository's configuration, its
  index or the shared part of a split index is a link, not a regular file, or unreadable),
  `git-not-found`, `git-too-old` (older than 2.32) and `git-failed` (a sparse index, say);
  `capped` for `timed-out`, `output-too-large` and `index-too-large` (the index with its shared
  part). When the production misuse rules could not be run again on test files production code may import, the `misuse` row is
  `capped`, with `misuse:imported-test-code` (the analysis workers had stopped) or
  `misuse:imports-unresolved` (the imports between modules could not be resolved) counting the
  files. It is `capped` as well, with `misuse:setting-defaults`, when the analysis workers had
  stopped before the files with findings that a setting holds back were checked against the other
  files; the row counts the files left as they were.
- Each memory budget of `ScanConfig` caps only its own rows. When `max_source_bytes` leaves
  files out, the `parse` row is `capped`, with `parse:max_source_bytes` (`capped`) counting the
  files. When `max_program_values` leaves modules out of the flow analysis, the `bind` row is
  `capped`, with `binding:max_program_values` (`capped`) counting the modules; their files were
  parsed, so this budget does not cap the `parse` row.
- The `layers` also hold one `capped` row per work bound the flow analysis reached. Its name is
  `<stage>:<bound>` where work was left out, and `coarser:<stage>:<bound>` where the analysis went
  on with a less precise answer; its `work` is how many distinct functions, calls, values, classes,
  modules or paths the bound was reached at, or how many work items were left out. For example
  `{"name": "binding:max_paths_per_value", "state": "capped", "wall_ms": 0, "work": 12}` or
  `{"name": "coarser:arguments:max_element_visits", "state": "capped", "wall_ms": 0, "work": 1}`.
  `taint:assumed-base-url-prefix` counts the sink values whose host was taken as fixed because the
  value before it was assumed to be a base URL; no work was left out there, and SARIF gives this
  row as a note that says what was assumed. The rows `bind`, `taint`, `witness` and `stored` are
  `capped` only when a bound stopped their stage; a bound that cut a list or gave a coarser answer
  leaves them `ran`. New bounds may add names, so a client must accept rows it does not know.
  `docs/engine-design.md` ("Work bounds and their rows") lists them.
- A file row is flat: the status fields sit next to the file fields, for example
  `{"path": "static/app.min.js", "kind": {"source": "javascript"}, "size": 90211, "status": "skipped", "rule": "minified"}`
  or `{"path": "web/App.vue", "kind": "vue", "size": 4120, "hash": "…", "status": "partial", "reason": "parse-errors", "ranges": [{"start": 120, "end": 180}]}`.
- `languages`: the band every language with analysed files is analysed at (see "Reserved format
  fields"); `deep` for every language today. Absent when no file was analysed.
- `sinks_without_witness`: one row per sink whose dangerous values carry a class but whose (sink,
  class) group got no witness, so no finding, sorted:
  `{"path": "app/views.py", "line": 42, "class": "sql-injection", "sink": "py.db.sqlalchemy-execute", "state": "capped"}`.
  `state` is `capped` (a work bound stopped the witness search, or its budget was spent before
  it), `shared-state` (every path from a source passes through more stores into state kept
  across calls than a witness follows) or `not-found`. Absent when every such group has its
  witness; the scan summary counts the rows.
- `frameworks`: the spec packs in use, and with `modelled: false` the web frameworks without a model
  that production code uses; `name` is then the framework's name, such as `Koa`. Request data that
  enters through one of those is not followed.
- The `layers` rows of the lowering count the places where it reached a limit, each `capped`:
  text it stopped copying or taking apart (`coarser:lowering:string-parts`,
  `coarser:lowering:membership-test`, `lowering:template-parts`), conditions it read only in part
  (`coarser:lowering:check-depth`, `coarser:lowering:check-leaves`), and what it left out of a
  very long literal (`lowering:literal-bytes`), of the syntax read ahead of a function
  (`lowering:scan-nodes`) or of a type annotation (`lowering:type-annotation`).
- A file of a planned language (Go, Java, PHP, C#, Kotlin, Ruby) is a `not-analysed` row with
  `what` `<language>: no profile`, for example
  `{"path": "cmd/main.go", "kind": "other", "size": 311, "status": "not-analysed", "what": "Go: no profile"}`.
- A `crashed` file can still have flow findings: when only the local rules failed on it, `detail`
  says so and its flows are searched all the same.
- `text`: the engine-rendered summary, at most `max_chars` characters; `truncated` says whether it
  was cut. It starts with the sentences of `failures` (3.2) when a stage of the scan failed, also for
  a stored scan.

### 3.6 `slice`

The redacted evidence slice of one flow finding, for a judge (BYOK or the user's own agent).

Params:

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "id": "HK-0002", "max_chars": 24000}
```

Result:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "id": "HK-0002",
  "occurrence_id": "hk1-6b1f0c2a9d8e7f6a5b4c3d2e",
  "class": "sql-injection",
  "tier": "candidate",
  "redaction": "redact-v1",
  "witness": "w-3",
  "text": "…redacted code and path facts…",
  "truncated": false,
  "nodes": [
    {"node": 14, "role": "source", "label": "source `py.flask.request.args` (API source)"},
    {"node": 22, "role": "step", "label": "string building: built into a string"},
    {"node": 31, "role": "sink", "label": "sink `py.stdlib.sqlite3-execute`, data lands in the query text"}
  ],
  "unresolved_calls": [],
  "incomplete_regions": 0,
  "source_atoms": ["py.flask.request.args"],
  "position": "query-text"
}
```

- `redaction`: version of the engine's redaction function. Before a slice leaves the engine, the
  comments HunterKai recognises are dropped and the string literals it recognises are replaced by
  typed placeholders. This is not a guarantee: names, numbers and some text stay (see "What is sent" in
  [reference.md](reference.md#bring-your-own-key-byok)).
- `witness`: the witness id that claim atoms cite.
- `nodes`: the node ids that claim atoms may cite, with `role` one of `source`, `step`, `sink`,
  `guard`, `sanitizer`. A label is HunterKai's own words and spec atom ids and quotes nothing of the
  repository: that of a guard says what kind of check it is, and `text` shows the check. Node ids are
  numbered across the whole scan, so a node of another finding's slice is never this finding's.
- `text`: the lines around each node, redacted, under opaque file names (`file-1`, `file-2`, ...;
  no repository path). A line ending `<- node N role` is where node N is. The windows of the
  witness's nodes and the path facts are always written; a guard node is marked at the located
  sites of its check (in any file a marked site is in; each guard's first site before any
  guard's second, at most 8 per guard), and two windows of one file at most 12 lines apart are
  shown as one, with the lines between, only while the whole text stays within 20,000
  characters, so a reader that asks for at least that many never loses a witness node or the
  path facts to them. A longer gap is a `...` line. Then the path facts: the weakest call edge,
  the sanitizers and guards on the chop (`guard check sites not marked: N of M` when some sites
  are not marked), the unresolved calls on the chop, the regions not fully analysed, the
  hand-written source atoms (`hand-written source atoms: ...`) and where the tainted data lands
  in the sink (`position of the tainted data in the sink: ...`). The text is kept up to 64,000
  characters (`max_chars` may ask for fewer). In Vue and Svelte files only script blocks are
  shown.
- `source_atoms`: the finding's hand-written source atoms, the ids a `source_controlled` atom may
  cite (built-in atoms of role `source` or `param-source`; empty when the source is a naming
  heuristic). `position`: the position a `reaches_position` atom names to verify (where string
  building placed the tainted data, else the position the sink requires, else `any`). Both
  restate the engine's evidence so a judge that agrees with it can say so exactly; a judge that
  does not agrees with nothing it cites. Slices of runs recorded before these fields existed
  carry them too: they are derived from the finding when the slice is requested.
- `unresolved_calls`: calls on the chop that HunterKai could not resolve (redacted API paths).
- `incomplete_regions`: how many partial, skipped, crashed or capped regions the chop touches.
- `tier`: the tier the engine now records for the finding; `blocking_cause`, present only when
  the finding has one: its first blocking cause (for example `judge-unconfirmed` once a judge
  judged the candidate and the engine did not raise it, which then reads "candidate, judged, not
  raised").
- A finding without a witness (misuse, fact) returns `not_applicable`.

### 3.7 `submit_claims`

The judge's typed claim atoms for one finding, or the reason it was not judged. The engine
re-checks every atom against the scan's graph and alone decides the tier. Submitting again for the
same finding and the same judge role replaces the earlier submission. Model judging is
experimental and opt-in; a raise says only that a model's claims are consistent with the engine's
evidence. The CLI sends skeptic submissions only when the user asks for the skeptic pass
(`hunterkai scan --byok --skeptic`, or `byok.skeptic` true); an agent host submits them as it
chooses.

Params, with atoms:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "id": "HK-0002",
  "judge": {"kind": "byok", "role": "hunter", "provider": "anthropic", "model": "claude-opus-5-6", "prompt": "hunter-v1"},
  "atoms": [
    {"atom": "flows", "source": {"scan_id": "20261229T100000Z-1f3a5c7e", "node": 14}, "sink": {"scan_id": "20261229T100000Z-1f3a5c7e", "node": 31}, "class": "sql-injection", "witness": "w-3"},
    {"atom": "reaches_position", "sink": {"scan_id": "20261229T100000Z-1f3a5c7e", "node": 31}, "position": "query-text"},
    {"atom": "no_class_sanitizer", "witness": "w-3", "class": "sql-injection"}
  ],
  "usage": {"input_tokens": 1834, "output_tokens": 412, "cache_read_tokens": 0, "cache_write_tokens": 0, "cost_usd": 0.01558, "cost_is_upper_bound": false, "price_table_date": "2026-11-03"}
}
```

Params, not judged:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "id": "HK-0003",
  "judge": {"kind": "byok", "role": "hunter", "provider": "anthropic", "model": "claude-opus-5-6", "prompt": "hunter-v1"},
  "not_judged": "budget"
}
```

- Exactly one of `atoms` and `not_judged`.
- `atoms` is read strictly, before anything is checked or recorded: a list of 1 to 256 objects,
  each with an `atom` tag naming one kind of `ClaimAtom` and exactly that kind's fields (no
  unknown field, none missing or `null`). A node reference is exactly `{"scan_id", "node"}`, with
  a well-formed `ScanId` and an integer `node` from 0 to 4294967295. `class`, `position` and
  `reason` name a known class, sink position and decline reason. Strings are bounded: `witness`
  1 to 128 characters, `spec_atom`, `policy_atom` and `mechanism` 1 to 256, `condition` up to
  2,000, `code` and each of at most 16 `guard_kinds` 1 to 64. Anything else is `invalid_params`
  with a message that names the atom and the field (`atoms[2]: unknown field "tier" for a decline
  atom`), and nothing of the submission is recorded.
- `judge` holds exactly `kind`, `role` and the optional `provider`, `model` and `prompt` (each at
  most 256 characters). `judge.kind`: `byok` or `agent`. `judge.role`: `hunter` or `skeptic`.
  `provider`, `model` and `prompt` are optional for `agent`.
- `not_judged`: `budget`, `provider_error`, `refused`, `invalid_output`, `timeout` or `cancelled`.
- `usage`: present when a model call was sent. `cost_usd` is computed by the client from the dated
  price table; `cost_is_upper_bound` is `true` when the provider returned no usable token counts
  (after a timeout or a cut response, for example) and the reserved worst case was booked instead.
  The engine journals it for the scan's cost receipt.

Result:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "id": "HK-0002",
  "atoms": [
    {"index": 0, "verified": false, "reason": "recorded as a dispute; the engine could not certify the objection: no recorded fact shows that this check decides whether the sink runs; the finding stays listed"}
  ],
  "tier": "candidate",
  "blocking_cause": "judge-unconfirmed",
  "objection": {
    "state": "disputed",
    "node": 27,
    "mechanism": "guard",
    "reason": "no recorded fact shows that this check decides whether the sink runs",
    "location": {"path": "app/views.py", "line": 12}
  }
}
```

- `atoms`: one entry per submitted atom, in order; `reason` is engine-written. An atom that cites
  another scan, a node id that does not exist in this scan, or a node of another finding's slice
  is not verified. `path_feasible` and `policy_violation` are recorded but never verified in this
  version (no solver, policy findings are held at Plausible); `decline` and `judgement_note` are
  judgement only and never verified. A skeptic's `neutralizer_at` at a node of the finding's
  slice verifies only when the engine certifies the objection (below); otherwise its `reason`
  begins "recorded as a dispute" and says which condition failed.
- `unguarded` verifies only on a fully analysed chop that holds no check: on a chop that holds
  one its `reason` is "the chop holds checks the engine cannot rule out as guards", followed by
  "(first at <path>:<line>)" when the flow analysis located the checks.
- `source_controlled` verifies when it cites the witness's source node and a `spec_atom` the
  finding lists as a hand-written (`builtin`) source: role `source` (an API source such as
  `py.flask.request.args`) or `param-source` (a callback, decorator, class-method or file-export
  rule that made the handler parameter a source, such as a route decorator whose handler
  parameters are request data; the record also lists that rule under its own role). A rule that
  only typed a parameter, a type rule, a sink, and a naming heuristic (`param-source` with origin
  `heuristic`) never verify.
- `tier` and `blocking_cause`: what the engine now records for the finding. Only a finding the scan
  made a Candidate can change, and the rules are the same for `byok` and `agent` judges:
  - `not_judged` keeps it a candidate, with blocking cause `budget` or `not-judged`;
  - a hunter's verified `flows`, `source_controlled`, `reaches_position` and `no_class_sanitizer`
    atoms, with no other atom that failed (judgement-only atoms and path conditions aside), and,
    when the finding's chop holds any check, a verified `unguarded` atom, make it `validated`
    (BYOK) or `agent-observed` (an agent host); judgement-only atoms alone never do. Since
    `unguarded` verifies only on a chop without checks, a finding whose chop holds a check the
    engine cannot rule out as a guard is never raised;
  - any other hunter submission (a `decline`, a load-bearing atom missing, an atom that did not
    verify, or a chop that holds checks) keeps it a candidate, with blocking cause
    `judge-unconfirmed`: it stays in the default list, labelled as a candidate a model judged
    (never "not yet judged") by `explain`, the graph queries and every report. A report section
    or count that holds such candidates says how many are not yet judged and how many were
    judged and not raised;
  - a skeptic's objection: only the first `neutralizer_at` that cites a node of the slice counts.
    The engine **certifies** it when its own recorded facts and models show it holds: a `guard`
    objection at a guard node whose check carries a recorded control fact (its result decides
    whether the sink runs) and that the engine's check models accept for the finding's class; a
    `sanitizer` objection at a sanitizer or witness step whose call's result carries the value to
    the sink and that the engine's models accept as a sanitizer for the class. A certified
    objection makes the finding `unresolved`, with blocking cause `judge-objection`, whatever the
    hunter said. Any other objection is a **dispute**: the tier is the hunter's outcome,
    unchanged, and the finding stays listed. `source-not-controlled` and `sink-not-dangerous`
    objections are always disputes. In this version no analysis records the facts certification
    needs (a check or sanitizer the models accept for a flow's class already cuts the flow), so
    every objection is a dispute. An objection that cites another scan, a node the scan does not
    have or a node of another finding's slice is not verified, is recorded, and changes nothing;
    a skeptic that answers with no `neutralizer_at` (for example a `judgement_note`
    `no-objection`) objects to nothing.
  - The outcome of a judgement is derived again from its recorded atoms when the run is next read,
    by the rules of the engine that reads it; the atoms themselves never change. `verify` does the
    same with a bundle and lists the difference, with an `engine` difference on `judgements` when
    the bundle's claims were derived under older rules.
- `objection`: present for a skeptic's submission with atoms that holds a `neutralizer_at`.
  `state` is `certified`, `disputed` or `refused` (no `neutralizer_at` cites a node of the slice);
  `reason` is engine-written: what the engine certified, why it could not certify the objection,
  or why it was refused. `node`, `mechanism` and, when the engine located the node (a witness
  step, or a guard's first located check), `location` (`path`, `line`; repository data) are
  given for certified and disputed objections.
- `guarded_chop`: present when a hunter's claim would have raised the finding but for the checks
  on its chop: `guards` (how many the record lists) and `reason` (as for `unguarded` above). A
  claim with an `unguarded` atom that failed only because of those checks still gets
  `guarded_chop`; one whose `unguarded` atom failed for another reason (it cites another
  witness, say) does not, since that atom alone keeps the claim from a raise.
- `findings`, `explain` and `report` show the tiers the engine now records; display ids and their
  order do not change.

### 3.8 `report`

Renders the scan's report in one format. With `output` the engine writes the file; otherwise it
returns the text.

Params:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "format": "sarif",
  "output": "/home/me/src/project/hunterkai.sarif",
  "show": ["validated", "validated-policy", "misuse-present", "candidate"],
  "sarif_include": ["validated", "validated-policy", "misuse-present", "candidate"]
}
```

- `format`: `text`, `json`, `sarif` or `md`.
- `output` (optional): absolute path. The engine writes the report there and returns `path` instead of
  `content`. A file is written atomically (a temporary file in the same directory, then a rename) and
  keeps the permissions it had; a named pipe or a device is opened and written to. The engine's own open
  files (`/dev/stdout`, `/dev/fd/1`) are refused with `output_failed`: its standard output carries the
  answers.
- `show` (optional): tiers listed in full in `text` and `md`; other tiers appear as counts.
  Default: `validated`, `validated-policy`, `misuse-present`, `candidate`. Without `show`, at most
  five entries of a rule and twenty entries of candidates are listed, and the rest is counted by
  rule; candidates that start at the same source line are one entry.
- `sarif_include` (optional): tiers emitted as SARIF results. Default: the `show` default and
  `unresolved`, as `kind: review` results: a finding whose objection the engine certified (section
  3.7) stays in SARIF. Only a certified objection makes a finding `unresolved`, so an offline
  scan's SARIF is the same either way.
- `text` and `md` print, under each finding a skeptic objected to, the place the model cited and
  what the engine made of the objection: "A model disputed this finding (<mechanism>) at
  <path:line>; the engine could not certify the objection (<reason>), so it stays listed", or,
  certified, "the engine certified the <mechanism> at <path:line>". Neither says the code is safe.
  `json` gives such a finding a `dispute` object and `sarif` its result an `hk.dispute` property,
  both `{"mechanism", "location"?: {"path", "line"}, "reason", "certified"}`; a report of a run
  without judgements holds neither.
- `json` carries the coverage ledger and, whatever `show` says, at most 5,000 findings, each with
  its `scope`; it says so when there are more, and the run state holds every record. When the scan
  found web frameworks without a model, `summary.unmodelled_frameworks` is
  `{"names": [...], "statement": "..."}`; `sarif` then has the run property
  `hk.unmodelled_frameworks` and the notification `hk.coverage.unmodelled-framework`, and `text`
  and `md` print the statement.
- `include_tests` (optional, default `false`): list findings in test scope (section 3.3) too.
  Without it, `text`, `md` and `sarif` leave them out, and `text` and `md` end with one line that
  says how many were left out.
- A diff scan's reports, in every format, list the selected findings only, and say what the scan
  was compared with and how many findings of the tree they leave out (or, when the change set
  could not be read, why every finding is listed). `json` carries the scope under `diff`
  (including why each listed finding was selected, and in `unread_workflows` the changed workflow files
  that were not checked completely, which `text` and `md` name in a sentence). There,
  `diff.changed_source_files` counts the changed Python and JavaScript/TypeScript files that the scan
  analysed. Files it left out (minified, too large, vendored) are not counted, so 0 does not mean that the
  change holds none: they are in `diff.skipped_changes`. `diff.unmatched_names` (optional) holds the first
  five list entries that name no file of the scan or are not relative paths inside it, as the list has
  them (escape them). The summary of the report adds
  `diff_statement`, `outside_diff` and, when the scan left changed source files out,
  `skipped_changes_statement`. `sarif` carries `run.properties["hk.diff"]`, an `hk.diff` property on
  each result, `baselineState` (`new`, `unchanged`, or `updated` for a finding of the base with which more
  is wrong now) when the base results were complete, a
  warning notification `hk.diff.base-unavailable` when the change set could not be read, and a
  notification `hk.diff.skipped-changes` for the changed source files left out, a warning when an
  ignore rule hides one.
- When ignore rules left source files or folders out, `text` and `md` name them, and `sarif` has the
  notification `hk.coverage.ignored`.
- `limit` (optional): list at most this many findings in full in `text` and `md`; an entry may also
  name up to three more candidates of each rule that start at its source line.
- `routes` (optional, default `false`): list the routes in `text`, and in the `text` and `md` reports
  of a diff scan.
- `max_chars` (optional): cap on `content` for `text` and `md`; ignored with `output`.

Result, with `output`:

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "format": "sarif", "path": "/home/me/src/project/hunterkai.sarif", "bytes": 48213, "findings": 3}
```

Result, without `output`:

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "format": "text", "content": "HunterKai 0.1.0 …", "truncated": false, "bytes": 2210, "findings": 3}
```

- `findings`: how many findings the report lists, in full or by id and place (SARIF: how many
  results).
- The last line of `text` and `md` is the command that explains the first listed finding, when there
  is one. Before it, `md` has the routes section of the scan's route inventory (the policy's state,
  at most 50 routes with their checks and object reads, at most 20 Assist pointers, the
  registrations that were not resolved); `text` says in one line how many routes there are, how many
  have no recognised check, and which frameworks' routes are not read. Neither says anything of
  routes when the inventory is empty or the scan was recorded without one.
- `json` carries the route inventory under `route_inventory`, and `sarif` as the run property
  `run.properties["hk.routes"]`, never as results (routes and Assist pointers are not findings;
  a policy violation is a finding record already). Both have the same shape:

  ```json
  {"version": 1, "complete": true, "total": 10, "listed": 10, "routes": [{"id": "rt1-…", "method": "POST", "path": "/billing/invoices/<int:invoice_id>/void", "…": "as the routes of inventory (3.22)"}], "routes_omitted": 0, "test_code_registrations": 0, "pointers": [], "pointers_total": 4, "unresolved": [{"rule": "…", "reason": "unresolved-path", "location": {"path": "…", "line": 9, "col": 1}}], "unresolved_total": 1, "frameworks": ["python/flask"], "policy": {"state": "accepted", "rules": 7, "violations": 3}, "statement": "Routes, the checks found on them …"}
  ```

  The inventory is carried whole while it fits: in `json` 2,000 routes, 1,000 pointers, 1,000
  unresolved registrations and 64 checks and 64 object reads per route; in `sarif` 200, 50, 50
  and 16. Past that the report carries a bounded summary: every count, the first routes, pointers
  and registrations in inventory order (a route whose lists were cut says `checks_omitted` or
  `object_reads_omitted`), `complete: false`, and `full_inventory`
  (`{"file": "inventory.json", "scan_id": "20261229T100000Z-1f3a5c7e", "note": "…"}`): the run's
  `inventory.json` holds all of it, and `inventory` pages through it. Repository strings are
  secret-masked and escaped. A scan recorded without an inventory carries neither. `complete` is also `false` when
  `unmodelled_frameworks` is present: `unmodelled_frameworks_note` says that the routes of those
  frameworks are missing. It is `false` too when a stage of the scan failed; `failures` then holds the
  sentences.
- When a stage of the scan failed, every format says so. `json` lists the sentences in
  `summary.failures`. `sarif` sets `invocations[0].executionSuccessful` to `false` and has an error
  notification `hk.scan.stage-failed` for each. The message of a report without findings
  (`zero_finding_message`, `hk.zero_finding_message`) starts with them.
- `content` is safe to print: `text` holds no terminal escape sequences and escapes every
  repository string; `md` escapes Markdown; `json` and `sarif` escape inside JSON strings.
- A failed write returns `output_failed`; no file is left half-written at `output`.

### 3.9 `shutdown`

Params: none (or `{}`). Result: `null`. The engine then exits with status 0.

### 3.10 `progress` notification

```json
{"jsonrpc":"2.0","method":"progress","params":{"scan_id":"20261229T100000Z-1f3a5c7e","phase":"parse","done":120,"total":480}}
```

- `phase`: `started`, `universe`, `parse`, `lower`, `bind`, `taint`, `misuse`, `tier`, `write`,
  `done`.
- `done` and `total` count files or work units of the phase; `total` is `null` when unknown.
- `started` comes first, before the engine reads any file, so the client learns the `scan_id`
  early; `done` comes last, just before the `scan` response.
- During a scan the engine sends a notification at least every 10 seconds (repeating the last
  values is fine) and at most about 10 per second. The client treats a scan with no message for
  several minutes as hung and stops the engine.

### Graph queries

`expand`, `callers`, `guards` and `list_validated` let a judge (in practice the user's agent host,
through the MCP server) look around a finished scan before it submits claims. They read only what
the run keeps: the findings with the tiers the engine now records, the evidence behind `slice`,
the judgements, and the scan's graph (`graph.json` in the run directory: the calls between the
scan's own functions as call resolution decided them, the handler registrations route rules
found, the function of each witness step and the located sites of each check on a chop). They
never re-read the repository and change nothing.

Rules shared by the four:

- Params are strict: a parameter the method does not take is `invalid_params`, as is a `NodeId`
  or `FunctionId` that is not an integer from 1 to 4294967295, a `ScanId` of the wrong form (one
  that looks like a path included) or a `limit` above the method's largest page.
- An id of the right form that names nothing in the scan is `unknown_node`. A scan recorded by an
  engine that kept no graph is `not_applicable` (scan again); a graph that fails its MAC check is
  `internal_error`, and the engine keeps serving.
- `max_chars` (default 8000) caps `text`; larger values count as 64,000. `truncated` says whether
  `text` was cut.
- Unlike `slice`, these results are not redacted for a model: they carry repository paths and
  names (raw in the structured fields, with secrets masked; escaped in `text`) so a judge can find
  the code. A client that forwards them to a model provider treats them like `explain` text.
- The graph is the union of the witnesses the scan recorded plus the scan's call graph. Library
  code is not in it, and calls HunterKai could not resolve are not edges. A record lists at most
  the first and the last 24 steps of a longer witness; the steps between are counted, not listed.

### 3.11 `expand`

A node with its neighbours: the steps before and after it on its own witness, and the nodes of
other witnesses at the same code site with their own neighbours.

Params:

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "node": 35, "max_chars": 8000}
```

Result:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "node": {"node": 35, "finding": "HK-0004", "role": "step", "label": "parameter: enters a parameter of the called function", "step": 3, "steps": 5, "location": {"path": "app/db.py", "line": 4, "col": 15}, "symbol": "app.db.find_user", "function": 1},
  "class": "sql-injection",
  "tier": "plausible",
  "previous": {"node": 34, "finding": "HK-0004", "role": "step", "label": "propagation: propagator `py.builtins.mapping-get`", "step": 2, "steps": 5, "location": {"path": "app/views.py", "line": 10, "col": 12}, "symbol": "app.views.users", "function": 3},
  "next": {"node": 36, "finding": "HK-0004", "role": "step", "label": "string building: built into a string", "step": 4, "steps": 5, "location": {"path": "app/db.py", "line": 7, "col": 17}, "symbol": "app.db.find_user", "function": 1},
  "same_site": [{"node": 9, "finding": "HK-0001", "role": "step", "step": 3, "steps": 5, "previous": 8, "next": 10}],
  "same_site_total": 1,
  "text": "node 35 of HK-0004 (sql-injection, Plausible): witness step 3 of 5\n  node 35 (step): parameter: enters a parameter of the called function\n    at app/db.py:4:15 in app.db.find_user (function 1)\n…",
  "truncated": false
}
```

- `node`, `previous`, `next`: a node summary. `role` and `label` are those of `slice`. For a
  witness step: `step` and `steps` (its 1-based place on the whole witness and the witness's
  length), `location` (a `Place`), `symbol` (the enclosing function's name) and `function` (its
  `FunctionId`, when the call graph names it).
- `previous` is absent at the source and `next` at the sink. Where the record leaves steps out,
  `omitted_before` or `omitted_after` counts them instead.
- `same_site`: other witnesses' nodes at the same code site (same file and span), at most 32;
  `same_site_total` counts them all. `previous` and `next` are their neighbours' node ids.
- A guard or sanitizer node lies on the chop, not on the witness: it has no `previous` or `next`,
  and a guard node's result lists the located `sites` of its check (`{"location", "function"}`).

### 3.12 `callers`

The calls into a function of the scan, and its registrations as a handler.

Params: `scan_id` plus exactly one of `node` (a witness step node: its enclosing function) and
`function`; `offset` (default 0), `limit` (default 50, at most 200; 0 returns only the counts),
`max_chars`.

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "node": 37, "limit": 50}
```

Result:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "function": {"function": 1, "name": "app.db.find_user", "location": {"path": "app/db.py", "line": 4, "col": 1}},
  "total": 2,
  "offset": 0,
  "callers": [
    {"function": 2, "name": "app.db.audit", "location": {"path": "app/db.py", "line": 12, "col": 12}, "edge": "strict", "via": "direct", "nodes": [], "witness_entries": []},
    {"function": 3, "name": "app.views.users", "location": {"path": "app/views.py", "line": 13, "col": 21}, "edge": "strict", "via": "direct", "nodes": [], "witness_entries": [{"finding": "HK-0004", "from": 34, "to": 35}]}
  ],
  "routes": [],
  "routes_total": 0,
  "calls_omitted": 0,
  "text": "callers of app.db.find_user (function 1), defined at app/db.py:4:1: 2 calls in the scan\n  …",
  "truncated": false
}
```

- `function`: the function asked about, with the `Place` of its definition.
- `callers`: one entry per call, by call site; `location` is the call site and `function` and
  `name` the calling function. `edge` is the call's edge tier; `via` is `direct`, `constructor`
  (instantiating a class runs its constructor) or `callback` (a library call that a callback rule
  models calls the function); `name_based: true` marks a target found only by method name.
- `nodes`: witness step nodes inside the call site's span. `witness_entries`: recorded witnesses
  that step from the calling function into a parameter of this one (`from` and `to` are node
  ids). Each lists at most 8 per call.
- `routes`: the registrations of the function as a handler that route rules found (`rule`, the
  registration's `location` and the `route` when it is a string constant), at most 32;
  `routes_total` counts them all.
- `calls_omitted`: calls the scan's call graph left out at its bound (a `call-graph` capped row in
  the ledger); when it is not 0, callers may be missing.
- A guard or sanitizer node is `not_applicable`, as is a step whose function is not in the call
  graph.

### 3.13 `guards`

The checks on the chop of a node's witness that could guard the node.

Params:

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "node": 37}
```

Result:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "node": 37,
  "finding": "HK-0004",
  "witness": "w-4",
  "dominance": "unproven",
  "total": 1,
  "guards": [
    {"node": 38, "description": "comparison in app.views.users", "label": "guard: compares or negates a value of the path", "sites": [{"location": {"path": "app/views.py", "line": 11, "col": 8}, "position": "before-call", "function": 3, "step_node": 34, "call": {"path": "app/views.py", "line": 13, "col": 21}}]}
  ],
  "checks_before_node": 1,
  "sites_omitted": 0,
  "sanitizers": [],
  "region_complete": true,
  "text": "checks on the chop of HK-0004 (witness w-4) that could guard node 37: 1\n  …",
  "truncated": false
}
```

- This version records no control flow: `dominance` is always `unproven`, and no result says that
  a check dominates the node. A check is a value of the path that reaches a comparison, a
  negation, or a call whose result is compared.
- `guards`: the finding's guard nodes (at most 32; `total` counts every distinct check on the
  chop), each with its `description` and the located `sites` of the check (at most 8 per guard;
  `sites_omitted` counts the rest).
- `position` is a fact of source order relative to the witness up to the node (for a guard or
  sanitizer node, the whole witness): `before-step` (before a witness step in that step's
  function; `step_node` names it), `before-call` (before every call through which the witness
  leaves `step_node`'s function for the next step's parameter; `call` is the earliest),
  `in-step-function` (in such a function, after the witness's points there) or `elsewhere`.
  `checks_before_node` counts the sites before a step or a call.
- `sanitizers`: the sanitizer nodes on the chop. `region_complete`: whether the chop was fully
  analysed. An `unguarded` atom verifies only when `total` is 0 and the chop is complete.

### 3.14 `list_validated`

The findings whose tier the engine raised after re-checking a judge's claim atoms: `validated`
for a BYOK judge, `agent-observed` for an agent host.

Params:

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "offset": 0, "limit": 50}
```

`limit`: default 50, at most 1000.

Result:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "total": 1,
  "offset": 0,
  "findings": [
    {"id": "HK-0002", "occurrence_id": "hk1-6b1f0c2a9d8e7f6a5b4c3d2e", "class": "sql-injection", "title": "SQL injection: request data reaches a query", "tier": "agent-observed", "location": {"path": "app/views.py", "line": 31, "col": 5}, "judge": {"kind": "agent", "role": "hunter"}, "atoms": 4, "verified": 4, "received_at": "2026-11-12T09:30:00Z"}
  ],
  "text": "findings the engine raised after re-checking claim atoms: 1 (0 Validated by a BYOK judge, 1 agent-observed by an agent host)\n  …",
  "truncated": false
}
```

- `findings`: in report order. `judge`, `atoms`, `verified` and `received_at` describe the
  hunter submission that raised the finding (`provider`, `model` and `prompt` when the judge sent
  them).
- A later submission that does not verify, or a skeptic's objection the engine certified, lowers
  the finding again, and it leaves this list. A disputed objection leaves it listed.

### Review records

`dismiss`, `remove_dismissal`, `list_dismissals`, `write_baseline` and `read_baseline` write,
remove and show the review records of a repository: one dismissal file per finding
(`.hunterkai/dismissals/<occurrence id>.json`) and the baseline (`.hunterkai/baseline.json`).
The records live in the repository so a team shares them through version control; the engine is
their only writer.

Rules shared by the five:

- Params are strict (an unknown parameter is `invalid_params`). `root` is the absolute path of the
  repository; the state directory must lie outside it. `scan_id`, when given, must be a completed
  scan of that root (another root's scan is `invalid_params`); otherwise the latest completed
  scan of the root is used, and a root without one is `unknown_scan`.
- `id` is a display id of that scan (`HK-0001`) or an occurrence id. Anything else, a path or a
  traversal included, is `invalid_params` before the engine touches a file.
- `reason` and `author` are trimmed, at most 4,096 and 256 characters, and hold no control or
  bidirectional formatting character; `author` is who the client says the person is.
- `confirmation` is how the person confirmed a dismissal or a baseline: `terminal` (they answered
  yes on a terminal) or `ci-yes` (their own command passed `--yes` on a run without a terminal).
  The engine never asks and cannot see a terminal, so the client must state it; it is recorded
  in the dismissal file. The CLI's rule (`docs/reference.md`, Dismissals and
  baselines): it refuses a command an agent host runs (the environment sets `CLAUDECODE`,
  `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED` or `CURSOR_AGENT`); on a terminal it always asks; without one
  it refuses unless `--yes` is given and the `CI` environment variable is set. The MCP server calls
  only `read_baseline`, to learn which scans of the folder there are, and has no tool that writes,
  removes or lists a record.
- Writes are atomic, never follow a symbolic link, and run under the repository's ledger lock,
  so concurrent writers, in one engine or several, leave one valid file. A write that fails (a
  read-only directory, a file or a link where `.hunterkai/` should be) is `record_failed`, and
  nothing is half-written. A record is never larger than a scan reads (64 KiB for a dismissal
  file, 16 MiB and 200,000 entries for the baseline): a baseline beyond that is `record_failed`.
- A record holds only while the finding's cone signature is unchanged. Scans honour the records
  only when trusted (3.2); the results here say whether the compared scan was (`scan_trusted`).
- A record keeps the scope of its finding: `"scope": "test"` when the finding was in test scope
  (absent for production). Such a record holds only while the finding stays in test scope: its
  author reviewed test code, not code the application runs. Listings call it `lapsed` once the
  finding is in production scope.
- Listings compare each record with the scan: `active` (the finding is there with the same cone
  signature), `lapsed` (it is there, but its evidence, its scope or the number of findings just like
  it changed: it is open again), `no-finding`
  (the scan does not report it), `not-checked` (the root has no completed scan), `invalid` (a
  file that is not a valid record, or a link), `capped` (more than 50,000 dismissal files: none is
  honoured). Repository text in them (`path`, `reason`, `author`) is raw: escape it before display.

### 3.15 `dismiss`

Params:

```json
{"root": "/home/me/src/project", "id": "HK-0002", "reason": "the name is checked against an allowlist upstream", "author": "me", "confirmation": "terminal"}
```

Optional: `scan_id`.

Result:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "occurrence_id": "hk1-6b1f0c2a9d8e7f6a5b4c3d2e",
  "path": ".hunterkai/dismissals/hk1-6b1f0c2a9d8e7f6a5b4c3d2e.json",
  "replaced": false,
  "cone_signature": "cone1-0a1b2c3d4e5f60718293a4b5",
  "author": "me",
  "time": "2026-11-29T10:00:00Z",
  "engine_version": "0.1.0",
  "confirmation": "terminal",
  "finding": {"id": "HK-0002", "title": "SQL injection: request data reaches a query", "tier": "candidate", "class": "sql-injection", "path": "app/views.py", "line": 31, "cone_signature": "cone1-0a1b2c3d4e5f60718293a4b5", "disposition": "open"},
  "scan_trusted": true,
  "journal": {"recorded": true}
}
```

- The file holds `occurrence_id`, `cone_signature`, the `guards` and `sanitizers` on the chop
  (the evidence the person saw: at most 256 of each, each cut to 256 characters, and fewer when
  they would not fit in a 64 KiB file; the cone signature covers every check whatever the lists
  hold), `disposition` (`human_dismissed`),
  `reason`, `author`, `time` (RFC 3339 UTC), `engine_version` and `confirmation`, and `scope`
  (`test`) when the finding is in test scope. No code, no snippet, no secret.
- `replaced`: a dismissal of the finding was already there; the new one replaces it.
- `journal`: whether the dismissal was also appended to the repository's disposition log in the
  state directory (append-only, hash-chained, outside the tree). When `recorded` is `false`,
  `reason` says why; the file in the tree is written either way.

### 3.16 `remove_dismissal`

Params: `root`, `id` (an occurrence id, or a display id of `scan_id` or the latest scan),
`author`, optional `scan_id`. Removing only ever reopens a finding, so it takes no confirmation.

Result:

```json
{"occurrence_id": "hk1-6b1f0c2a9d8e7f6a5b4c3d2e", "path": ".hunterkai/dismissals/hk1-6b1f0c2a9d8e7f6a5b4c3d2e.json", "removed": true, "journal": {"recorded": true}}
```

- `removed`: `false` when there was no such file (nothing changed, no journal entry).

### 3.17 `list_dismissals`

Params: `root`, optional `scan_id`, `offset` (default 0) and `limit` (default 100, at most 1000).

Result:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "scan_trusted": true,
  "total": 2,
  "offset": 0,
  "counts": {"active": 1, "lapsed": 1, "no_finding": 0, "not_checked": 0, "invalid": 0, "capped": 0},
  "dismissals": [
    {"path": ".hunterkai/dismissals/hk1-6b1f0c2a9d8e7f6a5b4c3d2e.json", "state": "lapsed", "occurrence_id": "hk1-6b1f0c2a9d8e7f6a5b4c3d2e", "reason": "…", "author": "me", "time": "2026-11-29T10:00:00Z", "cone_signature": "cone1-…", "engine_version": "0.1.0", "confirmation": "terminal", "finding": {"id": "HK-0002", "title": "SQL injection: request data reaches a query", "tier": "candidate", "class": "sql-injection", "path": "app/views.py", "line": 31, "cone_signature": "cone1-1b2c3d4e5f60718293a4b5c6", "disposition": "open"}}
  ]
}
```

- Sorted by path. The files are read as a trusted repository's would be, to show them; listing
  never applies anything.
- `failures` (optional): what failed in the compared scan, as in the scan summary (3.2); absent when
  nothing did. `no-finding` then does not mean that the finding is gone, so a client says this before
  it shows the list.
- An entry carries `scope` (`test`) when its record was written in test scope.

### 3.18 `write_baseline`

Writes `.hunterkai/baseline.json` from a scan: every finding whose disposition is `open` or
`baselined`, test scope included, by occurrence id with its rule id and cone signature (no code,
no path, no snippet, no secret). An entry already in the baseline with the same cone signature
keeps its `added_at` and `added_by`. An entry records `scope` (`test`) when its finding is in
test scope; an entry written in test scope whose finding is in production scope now is written
again, as an entry added by this run.

Params: `root`, `author`, `confirmation`, optional `scan_id`.

Result:

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "path": ".hunterkai/baseline.json", "entries": 12, "added": 2, "kept": 10, "dropped": 1, "dismissed": 1, "refuted": 2, "test_scope": 3, "scan_trusted": false, "confirmation": "ci-yes"}
```

- `dropped`: entries of the previous baseline that are not in the new one. `dismissed`: findings
  left out because a person dismissed them (`human_dismissed`). `refuted`: findings left out
  because the engine refuted them with a certificate (`refuted_with_engine_certificate`); they
  are not counted as dismissed. `test_scope`: entries for findings in test scope.
- A trusted scan then marks each accepted finding `baselined` while its cone signature holds, so
  `findings` with `"dispositions": ["open"]` (and the CLI's `--fail-on`) see only new findings.
- A scan in which a stage failed is `not_applicable` and nothing is written: its findings are not
  complete, so the new baseline would drop accepted ones. Scan again, or name an earlier complete scan
  with `scan_id`.

### 3.19 `read_baseline`

Params: `root`, optional `scan_id`, `offset`, `limit` (as 3.17).

Result:

```json
{
  "path": ".hunterkai/baseline.json",
  "file": "valid",
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "scan_trusted": true,
  "total": 12,
  "offset": 0,
  "counts": {"active": 11, "lapsed": 0, "no_finding": 1, "not_checked": 0, "invalid": 0, "capped": 0},
  "entries": [{"occurrence_id": "hk1-…", "rule_id": "py.weak-cipher", "cone_signature": "cone1-…", "added_at": "…", "added_by": "ci", "state": "active", "finding": {"id": "HK-0001", "title": "Weak cipher (DES, 3DES, RC2, RC4, Blowfish or similar)", "tier": "misuse-present", "class": "weak-crypto", "path": "app/auth.py", "line": 12, "cone_signature": "cone1-…", "disposition": "baselined"}}]
}
```

- `file`: `absent`, `valid` or `invalid` (not valid JSON, an unknown version, a bad field, a
  link, or a file where `.hunterkai/` should be).
- `failures` (optional): as in `list_dismissals` (3.17).

### Verify bundles

Every scan writes a verify bundle, `verify.json`, in its run state (with its MAC, like every run
file), and the engine rewrites it whenever `submit_claims` records claims. `bundle` exports it;
`verify` re-derives it cold. Format version 1, one JSON object:

| Field | Meaning |
|---|---|
| `format`, `version` | `"hunterkai-verify-bundle"`, `1` |
| `schema`, `scan_id`, `engine_version` | the scan's |
| `derivation` | how the scan derived its results: `cold`, or reserved `warm` (absent in a bundle written before the field existed, which reads as `cold`); `verify` always re-derives cold |
| `pipeline` | `{"key": "pipe1-…", "spec_hash": "specs1-…", "rules_hash": "rules1-…"}`: the key covers the engine version, the schema, the spec packs, the misuse rules, the test-scope rule and the occurrence-id scheme |
| `config` | `{"mode", "trusted", "max_file_bytes", "max_depth", "include_vendored", "excludes", "outside_policy"?, "outside_policy_hash"?, "max_source_bytes"?, "max_program_values"?}`: the scan configuration that can change results; `outside_policy` is `true` when the scan read a route policy kept outside the tree (its path stays out of the bundle), and `outside_policy_hash` is `blake3-` and the hash of that policy's bytes (line endings normalised to LF) when the scan could read it; `max_source_bytes` is the scan's analysed-source budget when it is not the default, `max_program_values` the values budget when the scan set one, and `verify` re-derives under the same budgets |
| `tree` | `{"commit"?, "universe_hash": "univ1-…", "universe"?, "files": n, "analysed": [{"path", "hash"}]}`: the commit `HEAD` names when the root holds a `.git` directory (read from files; Git never runs), a hash over every file's path, kind, size, content hash and status before analysis and every skipped directory, `"universe": "git"` when Git's listing of the index guided the walk (absent when the walk ran alone), and each analysed file's content hash |
| `candidates` | every finding as the scan recorded it: `id`, `occurrence_id`, `rule_id`, `class`, `claim_type`, `tier` (before any judgement), `blocking_cause`, `cone_signature`, `disposition`, `scope`, `path`, `line` |
| `claims` | per judged finding: `finding`, `occurrence_id`, `witness`, `nodes` (the slice's node ids, in order), `hunter` and `skeptic` (`{"judge", "atoms", "not_judged", "results"}`: the claim atoms and the engine's check of each), and the `tier` and `blocking_cause` the engine recorded |
| `judgements` | written with `claims` only: the version of the outcome rules that derived the claims' tiers (2 today; a bundle with claims but without it was written under version 1) |
| `digest` | `bundle1-` and BLAKE3 over the bundle's compact JSON with an empty `digest` |

- The digest catches an edited or damaged bundle file; it is not a signature, since anyone can
  recompute it. What makes a bundle trustworthy is `verify`, which never takes a stored verdict
  as an input.
- A bundle holds repository paths and rule ids, never code, snippets or secrets.

### 3.20 `bundle`

Params: `scan_id`, optional `output` (absolute path; written as `report` writes a report, section
3.8).

Result, with `output`: `{"scan_id", "path", "bytes", "digest"}`. Without: `{"scan_id", "bytes",
"digest", "bundle": {…}}`; a bundle larger than 48 MiB needs `output` (`output_failed`). A run
whose bundle is missing (an earlier engine version, or a bundle that failed its MAC check and was
dropped) is `not_applicable`.

### 3.21 `verify`

Scans `root` again with the bundle's configuration and compares everything the bundle says with
what that scan derives. Progress arrives as for `scan`; the new scan is kept like any other.

Params: exactly one of `bundle` (absolute path of a bundle file, at most 256 MiB) and `scan_id`
(the bundle of a stored run), plus `root` (absolute path of the checkout), optional
`policy_file` (absolute path of the route policy kept outside the tree that the scan read, as
`ScanConfig.policy_file`), optional `trusted` (boolean, default `false`), optional `max_chars`
(as the graph queries) and optional `git` (the Git program, as for `scan`). A bundle records
only that its scan read such a policy (`config.outside_policy`), never the user's path, so the
re-derivation reads `policy_file` when the bundle says so and ignores it otherwise; when the
bundle says so and none is given, that is a `config` difference. When the bundle names the
policy by hash (`config.outside_policy_hash`), a `policy_file` with other content is a `config`
difference too (`field` `hash`), even when it gives the same findings.

The universe is listed the way the bundle's `tree.universe` says the scan listed it: a bundle
whose universe the walk built alone re-derives with Git's listing turned off, so the same tree
gives the same universe hash wherever Git is; a bundle with `"universe": "git"` re-derives with
it. When Git cannot list the checkout then (no Git, too old, failing, a bound), the universe
hashes, built two ways, are not compared: a `config` difference with subject `universe`
(`expected` `git`, `found` `filesystem (<reason>)`) says so, and the analysed files are still
compared one by one.

`trusted` is the caller's own decision about the checkout, made as for `scan` (the CLI passes
`true` only when `hunterkai trust` covers it). A bundle is data anyone can hand over, so it never
makes its re-derivation trusted: a bundle whose `config.trusted` is `true` re-derives trusted
only with `"trusted": true`; otherwise the checkout's in-tree dismissals, baseline and ignore
markers are ignored (and listed as ledger rows, as in any untrusted scan), and a `config`
difference with subject `trusted` says so. A bundle of an untrusted scan always re-derives
untrusted.

Result:

```json
{
  "ok": false,
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "rescan_id": "20261229T101500Z-2a4c6e8f",
  "differences_total": 2,
  "differences": [
    {"kind": "file", "subject": "app/views.py", "expected": "<hash>", "found": "<hash>", "detail": "an analysed file changed"},
    {"kind": "changed-finding", "subject": "hk1-6b1f0c2a9d8e7f6a5b4c3d2e", "field": "tier", "expected": "candidate", "found": "plausible", "detail": "HK-0002 at app/views.py:31 is re-derived with another tier"}
  ],
  "checked": {"candidates": 4, "claims": 1, "atoms": 4, "files": 120},
  "text": "verify: scan 20261229T100000Z-1f3a5c7e re-derived as scan 20261229T101500Z-2a4c6e8f differs in 2 places:\n  …",
  "truncated": false
}
```

- `ok` is `true` only when there is no difference and no stage of the re-derivation failed.
  `failures` (optional) says what failed, as in the scan summary (3.2). `differences` lists at most
  500; `differences_total` counts them all.
- `kind`: `bundle` (the digest does not match the content), `engine` (another engine version;
  subject `judgements`: the claims' tiers were derived under older outcome rules), `pipeline`
  (another pipeline key), `tree` (another commit, or another universe hash), `file` (an
  analysed file changed, is gone or is new), `missing-finding`, `new-finding`, `changed-finding`
  (`field` names `rule_id`, `class`, `claim_type`, `tier`, `blocking_cause`, `cone_signature`,
  `disposition` or `scope`), `claim-evidence` (the claimed finding or its witness is not
  re-derived, or its slice has another number of nodes), `claim-atom` (an atom's re-check gives
  another result than the bundle records), `claim-tier` (the claims give another tier when the
  engine derives it again) and `config` (the re-derivation lacked part of the scan's
  configuration: a route policy kept outside the tree that was not given, subject
  `policy_file`, the trust of a trusted scan, subject `trusted`, or Git's listing of the
  universe, subject `universe`).
- Claims are re-checked, never trusted: each atom's node references to the bundle's scan move to
  the node at the same place of the new slice (a node outside the slice becomes node 0, which
  never verifies), its witness to the new witness, and the engine checks the atoms and derives
  the tier again exactly as `submit_claims` does.
- A bundle that cannot be read or is not a valid bundle (an unknown field, another format or
  version, a claim atom `submit_claims` would refuse, a finding listed twice, claims about one
  finding given twice or about a finding the bundle does not list) is `invalid_params`, before
  any scan; a scan the engine cannot run is `scan_failed`.

### Route inventory and route policy

`inventory`, `policy_draft` and `policy_check` read a scan's route inventory and a repository's
route policy. None of them writes a file: `hunterkai policy init` writes the draft on the CLI's
side, and `hunterkai policy accept` writes the acceptance record only after a person confirms it
on a terminal.

### 3.22 `inventory`

The route inventory of a finished scan, a page at a time: the routes the spec packs' route rows
found, the checks on each route's way to its handler, the objects each handler reads by a key,
the Assist pointers and the route policy's state (`docs/engine-design.md`, section 11). It reads
only the run's `inventory.json` and changes nothing.

Params:

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "offset": 0, "limit": 50, "pointers": 20, "max_chars": 8000}
```

- Strict, as the graph queries: an unknown parameter is `invalid_params`.
- `offset`: default 0. `limit`: routes listed, default 50, at most 200. `pointers`: pointers
  listed, default 20, at most 200. `max_chars`: default 8000, larger values count as 64,000.

Result:

```json
{
  "scan_id": "20261229T100000Z-1f3a5c7e",
  "total": 10,
  "offset": 0,
  "routes": [
    {"id": "rt1-9a1f0c2b3d4e5f60", "method": "POST", "path": "/billing/invoices/<int:invoice_id>/void", "action": false, "framework": "python/flask", "rule": "py.flask.method-decorator", "registration": {"path": "billing/views.py", "line": 32, "col": 1}, "handler": {"name": "billing.views.void_invoice", "location": {"path": "billing/views.py", "line": 33, "col": 1}}, "group": "billing/views.py:6", "checks": [], "reads_principal": true, "object_reads": [{"model": "Invoice", "call": "flask_sqlalchemy.query.Query.filter_by", "rule": "py.db.flask-sqlalchemy-query-filter", "request_key": true, "ownership": "filtered", "location": {"path": "billing/views.py", "line": 34, "col": 15}, "ownership_location": {"path": "billing/views.py", "line": 34, "col": 15}}]}
  ],
  "routes_omitted": 0,
  "test_code_registrations": 0,
  "pointers": [
    {"rank": 1, "kind": "missing-sibling-check", "route": "rt1-9a1f0c2b3d4e5f60", "siblings": 3, "siblings_with": 3, "check": "authentication", "model": null, "location": {"path": "billing/views.py", "line": 32, "col": 1}, "message": "3 of 3 sibling routes (…) carry an authentication check; none was recognised on this route."}
  ],
  "pointers_total": 4,
  "unresolved_total": 0,
  "frameworks": ["python/flask"],
  "unmodelled_frameworks": [],
  "policy": {"state": "accepted", "source": ".hunterkai/policy.yaml", "hash": "blake3-…", "rules": 7, "violations": 3, "accepted_by": "…", "accepted_at": "2026-11-29T10:00:00Z"},
  "text": "routes of scan 20261229T100000Z-1f3a5c7e: 10 (python/flask 10); route policy .hunterkai/policy.yaml accepted …",
  "truncated": false
}
```

- `routes`: in inventory order (path, method, handler, id). `path` is absent (`null`) for an
  action (a Server Action: `action: true`, called with POST from any page) and for a route whose
  path is not a constant. `group` names the routes' common owner (router, blueprint, application,
  URL configuration or directory): routes of one group are siblings.
- `checks`: `kind` is `authentication`, `role`, `ownership` or `unclassified` (code that runs
  before the handler and whose purpose is not known: a function or class of the project, or a
  dependency declared for the route, under the name the code gives it); `via` is `decorator`,
  `middleware`, `dependency`, `call`, `read`, `base`, `listed` or `principal-test`; `basis` is
  `spec` (a spec-pack row), `inferred` (from the body of a project function), `policy` (the
  accepted policy's `checks`) or `none`. Checks are found without control flow: a listed check is
  not proved to run first.
- `object_reads`: `ownership` is `filtered` (the read is limited to the current user),
  `checked` (the object is compared with the current user, or passed to an object-level check)
  or `unchecked`.
- `pointers`: Assist pointers, ranked: `missing-sibling-check` (the route lacks a check more than
  half of its `siblings` carry; `siblings_with` of them do) and `unchecked-object-read` (the route
  reads `model` by a request key without an ownership check; `siblings_with` of the `siblings`
  other routes that read it by a request key check ownership). Pointers are review pointers,
  never findings, and carry no percentage.
- `unresolved_total`: registrations that could not be resolved; each is a route row of the
  coverage ledger.
- `unmodelled_frameworks`: the web frameworks in use whose routes are not read. A library through
  which applications register no routes, such as Socket.IO, is not among them; the coverage ledger
  names it.
- `test_code_registrations`: registrations and mounts in test, fixture, example or build-tool
  code (the misuse rules' non-production paths), left out because the deployed application does
  not serve them; a `route-inventory:test-code` layer row counts them.
- Repository text in the structured fields is raw with secrets masked; `text` is escaped. It starts
  with the sentences of `failures` (3.2) when a stage of the scan failed: routes may be missing.
- A scan recorded without an inventory is `not_applicable`; a damaged
  `inventory.json` is `internal_error`.

### 3.23 `policy_draft`

A draft route policy built from a scan's route inventory, for `hunterkai policy init` to write.
The engine writes no file.

Params: `{"scan_id": "20261229T100000Z-1f3a5c7e"}` (strict).

Result:

```json
{"scan_id": "20261229T100000Z-1f3a5c7e", "content": "# Route policy for HunterKai, drafted …\nversion: 1\ndraft: true\n…", "rules": 6, "routes": 10, "rules_omitted": 0, "routes_unwritable": 0}
```

- `content`: YAML, always a valid policy marked `draft: true`, so it counts for nothing until a
  person reviews it, deletes that line and accepts it. Every rule is a suggestion from what the
  routes carry today. Repository strings appear only in YAML double-quoted scalars with every
  character outside printable ASCII escaped.
- `rules_omitted`: rules left out because a policy holds at most 2,000; `routes_unwritable`:
  routes whose path and handler cannot be written as a pattern. The draft says both in comments.
- A scan in which a stage failed is `not_applicable`, because routes may be missing from it.

### 3.24 `policy_check`

A route policy as a scan of `root` would find it, with its rules described for a person to
review before accepting it (`hunterkai policy accept`). It reads the policy and its acceptance
record only; it never scans and changes nothing.

Params:

```json
{"root": "/home/me/src/project", "trusted": true, "policy_file": "/home/me/.config/hunterkai/policies/0f3a…/policy.yaml", "max_chars": 8000}
```

- `root`: absolute path of an existing directory. `trusted` (default `false`): read the in-tree
  policy as a trusted scan would. `policy_file` (optional): an absolute path, as
  `ScanConfig.policy_file`. Strict parameters.

Result:

```json
{
  "policy": {"state": "unaccepted", "source": ".hunterkai/policy.yaml", "hash": "blake3-52defbe6…", "rules": 4, "violations": 0},
  "draft": false,
  "rules": {"routes": 2, "objects": 1, "checks": 1, "default": "authentication"},
  "text": "route policy .hunterkai/policy.yaml (blake3-52defbe6…): not accepted: it counts for nothing until a person accepts it\n  route rule 1: path /health require public\n  …",
  "truncated": false
}
```

- `policy.hash` is what an acceptance record must name: `blake3-` and the BLAKE3 hash of the
  policy's LF-normalised bytes. `hunterkai policy accept` shows `text`, asks, and writes the
  record beside the policy (`<stem>-acceptance.json`) with this hash:
  `{"version": 1, "policy_hash": "blake3-…", "accepted_by": "…", "accepted_at": "2026-11-29T10:00:00Z"}`.
- `rules` is absent (`null`) when the policy is missing, not read or not valid; `policy.detail`
  then says why.
- `text` escapes every policy string.

## 4. Offline one-shot form

```
hunterkai-engine scan <path> [--format text|json|sarif|md] [--output <file>] [--audit|--trusted]
                             [--show <tiers>] [--sarif-include <tiers>] [--routes]
                             [--max-file-bytes N] [--threads N] [--policy <file>]
                             [--max-source-bytes N] [--max-values N]
                             [--include-tests] [--bundle <file>]
                             [--diff <base> [--git <program>] | --changed-files <file>]
                             [--base-results <file>] [--fail-on <tiers>]
hunterkai-engine verify <bundle file | scan id> [--path <dir>] [--format text|json] [--policy <file>]
                        [--trusted]
hunterkai-engine version
hunterkai-engine --version
```

- Runs one offline scan and renders one report, with no RPC, no model and no network. This is the
  CI tool. The run is kept in the state directory like any other, and one summary line goes to
  stderr.
- `--format`: default `text`.
- `--output <file>`: write the report there instead of to stdout: to a file atomically, to a named pipe
  or a device as it is. A path where nothing can be written, such as a folder, is refused before the
  scan (exit status 3), and so is one of `--bundle`.
- `--audit` (the default) and `--trusted`: without `--trusted` the scan is untrusted
  (`ScanConfig.trusted = false`): in-tree `.hunterkai/` files and inline ignore markers are
  ignored and listed as ledger rows. `--trusted` honours them; use it only for a repository you
  trust, such as a CI job that scans its own default branch, never for code you did not write or
  for pull requests from forks.
- `--show <tiers>` and `--sarif-include <tiers>`: comma-separated tier names, `all` or `none`, as
  `show` and `sarif_include` of `report` (3.8).
- `--routes`: as `routes` of `report` (3.8).
- `--max-file-bytes N` and `--threads N`: `ScanConfig.max_file_bytes` and `ScanConfig.threads`
  (analysis worker processes, and threads of the engine itself, 1 to 64). Without `--threads` the
  engine uses a thread for every core and as many workers as the amount of source needs, at most
  one for every core. The results of the flow analysis are the same at any count.
- `--max-source-bytes N` and `--max-values N`: the scan's memory budgets,
  `ScanConfig.max_source_bytes` (at least 1) and `ScanConfig.max_program_values` (1 to
  1073741824). Without them the scan keeps the defaults, 300 MiB of analysed source and
  12000000 values.
- `--policy <file>`: `ScanConfig.policy_file`, a route policy kept outside the scanned tree (a
  relative path is taken from the working directory). It is read in untrusted scans too; an
  in-tree `.hunterkai/policy.yaml` is read only with `--trusted`.
- `--include-tests`: as `include_tests` of `report` (3.8). Without it, a line on stderr says how
  many findings are in test scope and what the report does with them (a JSON report marks them
  `"scope": "test"`, the other formats leave them out), and `--fail-on` does not count them.
- `--bundle <file>`: also write the scan's verify bundle (3.20) there, as `--output` writes the report.
- `--diff <base>` and `--changed-files <file>`: a diff scan, as the `diff` param of `scan` (3.2),
  with the Git program taken from the engine's own search path unless `--git` names it.
  `--base-results <file>`: the JSON report of a scan of the base. One more line about the diff
  scan goes to stderr.
- `--git <program>` (with `--diff` only, as `diff.git` applies only with `diff.base`): the Git
  program, an absolute path (a relative one is a usage error), checked as `diff.git` is: a
  program inside the scanned directory is never run, and the change set is then unavailable. The
  file universe's Git listing runs the same program, as with the `git` param of `scan`.
- `--fail-on <tiers>`: comma-separated tier names, `all` or `none`. Exit with status 1 when an
  open finding of these tiers is reported; in a diff scan, only a selected finding that counts as
  new does (3.2), and a changed source file that an ignore rule of the repository hides from the scan
  fails the run too. Default: none for a full scan; `validated`, `validated-policy`,
  `misuse-present` and `candidate` for a diff scan.
- `verify`: re-derives a bundle cold from the checkout at `--path` (default: the current
  directory), as the `verify` method (3.21) does, and prints its text (or its JSON result with
  `--format json`). The argument is read as a bundle file when such a file exists, and otherwise
  as the scan id of a run in the state directory. `--policy <file>` gives it the route policy kept
  outside the tree that the scan read (`policy_file` of the method). `--trusted` is `trusted` of
  the method: without it, a trusted scan's bundle re-derives untrusted and the difference is
  listed, so pass it only for a checkout you would scan with `--trusted`.
- State directory: `HUNTERKAI_STATE_DIR` if set; otherwise `%LOCALAPPDATA%\hunterkai\state` on
  Windows, and `$XDG_STATE_HOME/hunterkai` or `~/.local/state/hunterkai` elsewhere. The CLI uses
  the same rule and passes the result in `initialize`. Its `state-version` file is read first: a
  state directory written by a newer HunterKai is refused (exit status 3, and a message that
  names the way out).
- Exit status: 0 when the report was produced and no finding matched `--fail-on`, or when
  `verify` re-derived the bundle with no difference; 1 when a finding matched `--fail-on`, when an
  ignore rule hid a changed source file from a diff scan (except with `--fail-on none`), or when
  `verify` found a difference; 2 for a usage error; 3 when the scan or the write failed, when a stage of
  the scan, or of the re-derivation of `verify`, failed, or when a full scan with `--fail-on` found no
  Python or JavaScript/TypeScript file. Without `--fail-on`, findings change the status only in a diff scan.
  When a stage of the scan fails, the scan goes on and the report is written. The report and standard
  error say what failed, and the status is 3, or 1 when a finding matched `--fail-on` or `verify` found
  a difference all the same.

## 5. Typical sessions

Offline scan from the CLI:

```
→ {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"schema":"0.1","client":{"name":"hunterkai","version":"0.1.0"},"state_dir":"/home/me/.local/state/hunterkai"}}
← {"jsonrpc":"2.0","id":1,"result":{"schema":"0.1","engine":{"name":"hunterkai-engine","version":"0.1.0"},"methods":["initialize","scan","findings","explain","coverage","slice","submit_claims","report","expand","callers","guards","list_validated","dismiss","remove_dismissal","list_dismissals","write_baseline","read_baseline","bundle","verify","inventory","policy_draft","policy_check","shutdown"]}}
→ {"jsonrpc":"2.0","id":2,"method":"scan","params":{"root":"/home/me/src/project","config":{"mode":"offline","trusted":false}}}
← {"jsonrpc":"2.0","method":"progress","params":{"scan_id":"20261229T100000Z-1f3a5c7e","phase":"started","done":0,"total":null}}
← {"jsonrpc":"2.0","method":"progress","params":{"scan_id":"20261229T100000Z-1f3a5c7e","phase":"done","done":1250,"total":1250}}
← {"jsonrpc":"2.0","id":2,"result":{"scan_id":"20261229T100000Z-1f3a5c7e","summary":{"...":"..."}}}
→ {"jsonrpc":"2.0","id":3,"method":"report","params":{"scan_id":"20261229T100000Z-1f3a5c7e","format":"text"}}
← {"jsonrpc":"2.0","id":3,"result":{"scan_id":"20261229T100000Z-1f3a5c7e","format":"text","content":"…","truncated":false,"bytes":2210,"findings":3}}
→ {"jsonrpc":"2.0","id":4,"method":"findings","params":{"scan_id":"20261229T100000Z-1f3a5c7e","tiers":["candidate"],"dispositions":["open"],"limit":0}}
← {"jsonrpc":"2.0","id":4,"result":{"scan_id":"20261229T100000Z-1f3a5c7e","total":2,"offset":0,"findings":[]}}
→ {"jsonrpc":"2.0","id":5,"method":"shutdown"}
← {"jsonrpc":"2.0","id":5,"result":null}
```

A BYOK scan adds, for each eligible candidate: `slice`, the CLI's calls to the model, then
`submit_claims` with the atoms or the `not_judged` reason. The candidates come in report order,
except that those whose path holds a check (`guards_on_chop`) come last, because the engine never
raises them. Every eligible candidate gets exactly one `submit_claims` for each judge role that runs.

Agent mode (the MCP server, on behalf of the user's agent host) scans with `"mode": "agent"`, then
for the candidates the host chooses to judge: `slice`, any number of `expand`, `guards` and
`callers`, then `submit_claims` with an `agent` judge, and finally `list_validated`:

```
→ {"jsonrpc":"2.0","id":6,"method":"slice","params":{"scan_id":"20261229T100000Z-1f3a5c7e","id":"HK-0002"}}
→ {"jsonrpc":"2.0","id":7,"method":"guards","params":{"scan_id":"20261229T100000Z-1f3a5c7e","node":31}}
→ {"jsonrpc":"2.0","id":8,"method":"callers","params":{"scan_id":"20261229T100000Z-1f3a5c7e","node":14}}
→ {"jsonrpc":"2.0","id":9,"method":"submit_claims","params":{"scan_id":"20261229T100000Z-1f3a5c7e","id":"HK-0002","judge":{"kind":"agent","role":"hunter"},"atoms":[…]}}
← {"jsonrpc":"2.0","id":9,"result":{"scan_id":"20261229T100000Z-1f3a5c7e","id":"HK-0002","atoms":[…],"tier":"agent-observed"}}
→ {"jsonrpc":"2.0","id":10,"method":"list_validated","params":{"scan_id":"20261229T100000Z-1f3a5c7e"}}
```

## 6. Launching the engine

The CLI finds, checks and starts the engine like this. The engine does not depend on it, but the
release tooling must produce what it expects.

- **Where it looks**, and nowhere else (never the current directory, never the scanned tree, never
  `PATH`):
  1. `engine.path` in the user's configuration file (outside every scanned tree), for development;
     the file pins `engine.sha256` next to it.
  2. The platform package `@hunterkai/engine-<platform>-<arch>` (Node's `process.platform` and
     `process.arch`, for example `@hunterkai/engine-linux-x64`), installed next to the `hunterkai`
     package: in its own `node_modules`, or beside it in the same `node_modules` directory.
- **Platform package layout**:

  ```json
  {
    "name": "@hunterkai/engine-linux-x64",
    "version": "0.1.0",
    "os": ["linux"],
    "cpu": ["x64"],
    "hunterkai": {"engine": "bin/hunterkai-engine", "sha256": "<64 lowercase hex characters>"}
  }
  ```

  `hunterkai.engine` is a relative path inside the package (`bin/hunterkai-engine.exe` on
  Windows). Its version equals the `hunterkai` package's version. The package has no install
  scripts.
- **Check.** The CLI hashes the binary with SHA-256 and refuses to start it unless the hash equals
  the expected one. In `hunterkai audit` it also refuses an engine that lies inside the audited tree.
- **Start.** `<engine> serve` with no shell, the working directory set to the state directory, and
  a minimal environment built from an allowlist: on Windows `SystemRoot`, `SystemDrive`, `windir`,
  `TEMP`, `TMP` and a `PATH` of the system directories (plus `HOMEDRIVE`, `HOMEPATH`,
  `LOGONSERVER`, `USERDOMAIN`, `USERNAME` and `USERPROFILE` set empty, because Node's process
  spawner would otherwise copy the user's values in); elsewhere `PATH=/usr/bin:/bin` and `TMPDIR`
  when it is set. Nothing else is inherited. No provider key, and no variable whose name ends in
  `KEY`, `TOKEN` or `SECRET`, ever reaches the engine. The engine needs none: it finds its state
  directory through `initialize`.
