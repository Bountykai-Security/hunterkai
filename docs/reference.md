# Command reference

Every command, option and file of the `hunterkai` command line. For an introduction, start with the
[README](../README.md).

A Rust engine finds the flows and the misuse patterns. It is the only writer of findings, coverage
ledgers and reports. The `hunterkai` command starts the engine, talks to it over JSON-RPC (see
[rpc.md](rpc.md)) and prints what the engine rendered.

Guides: [your coding agent](coding-agents.md) · [continuous
integration](continuous-integration.md) · [supported frameworks and
libraries](supported-frameworks.md) · [platforms and Windows](platforms-and-windows.md) ·
[limits](limits.md).

This is a preview (0.1): commands and formats may change before 1.0. HunterKai does not find every
bug, and an empty report does not mean the code is secure.

**Contents:** [Safety properties](#safety-properties) · [Commands](#commands) ·
[Diff scans in CI](#diff-scans-in-ci) · [Check before you push](#check-before-you-push) ·
[The rule for coding agents](#the-rule-for-coding-agents) · [Interactive app](#interactive-app) ·
[Chat and `/fix`](#chat-and-fix) · [Bring your own key](#bring-your-own-key-byok) ·
[Agent mode](#agent-mode-mcp) · [Hand-over to a coding agent](#hand-over-to-a-coding-agent) ·
[Dismissals and baselines](#dismissals-and-baselines) · [Verify bundles](#verify-bundles) ·
[Test code](#test-code) · [Route inventory and route policy](#route-inventory-and-route-policy) ·
[Newer and withdrawn versions](#newer-and-withdrawn-versions) · [Configuration](#configuration) ·
[Development](#development)

## Safety properties

- **HunterKai never runs the code it scans.** No install, build, import, test or hook of the
  target.
- **No telemetry, and a scan needs no network.** An offline scan (the default) opens no connection itself,
  with one exception: `--diff` or `hunterkai check` in a repository you trusted whose `.git` names files on
  a network share (see [Diff scans in CI](#diff-scans-in-ci)). BYOK talks only to the provider you
  configured. Once a day HunterKai also asks npm whether there is a newer version: in the app, and beside a
  `scan` or `audit` that you start in a terminal (see [Newer and withdrawn
  versions](#newer-and-withdrawn-versions)).
- **The engine is found in two places only:** `engine.path` in your configuration (for
  development) or the `@hunterkai/engine-<platform>-<arch>` package installed next to this one.
  Never from the current directory, the scanned repository or `PATH`. Its SHA-256 must match the
  expected hash, or it is not started. This finds a damaged file; it does not prove [who built the
  engine](platforms-and-windows.md#check-who-built-a-package).
- **The engine gets a minimal environment** built from an allowlist (on Windows the variables the
  system needs, elsewhere a fixed `PATH`). No provider key, token or secret reaches it. Since that
  `PATH` rarely holds Git, the CLI names the first `git` on your own `PATH` that lies outside the
  repository around the scanned directory and outside the folders where a package manager puts the
  programs of dependencies: `node_modules`, the temporary folder of a Yarn 2 or later run, and a Python
  virtual environment. It does so in every scan and verify. The engine runs it with a scrubbed
  environment, only to list a copy of the repository's index and, with `--diff`, to read the base's
  history.
- **Keys:** only `HUNTERKAI_ANTHROPIC_API_KEY`, `HUNTERKAI_OPENAI_API_KEY` or your configuration
  file. A generic `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` is never read, so exporting one for
  another tool never turns BYOK on. Keys are redacted from every log and error.
- **Secrets in scanned code are masked where HunterKai recognises them** (prefix, length and a short
  hash), everywhere the same file repeats them and in route paths built from them, and so are values
  written the way credentials are: a bearer token, a password in a URL or after a `-p` option, the
  value of a name such as `DB_PASSWORD`. A secret no rule recognises, a short or encoded one, one that
  the code puts together from variables or function calls, the same value in another file where nothing
  marks it as a secret, and a file or function named after a secret can still appear in a report, in
  the stored results and in what an agent tool quotes. Read a report before you share it.
- **A mask can confirm a guess.** It shows up to four first characters, the length and a short hash of
  the secret. That is enough to test guesses, so treat a weak password as disclosed when others can
  read a report that shows its mask. A long random key cannot be guessed this way.
- **Configuration and state live outside every scanned tree**, so a repository can never route
  traffic, change the engine or mark itself trusted.
- **npm, pnpm and Bun install exactly the versions of all other packages that this version of
  HunterKai was tested with**, because the package contains them; Yarn chooses the versions of the
  indirect ones itself. A mirror of npm has to pass on the field `bundleDependencies`. Without it, npm
  chooses the versions itself and does not say so. npm 12 needs `--allow-remote=all` to add or update
  `hunterkai` with `npm install --package-lock-only` or `--dry-run`, because the package contains
  other packages. An ordinary `npm install` needs nothing.

## Commands

| Command | What it does |
|---|---|
| `hunterkai` | Open the interactive app (in a terminal; see [Interactive app](#interactive-app)). |
| `hunterkai scan [path]` | Scan a directory (default: the current one). Trusted only if you ran `hunterkai trust` on it. |
| `hunterkai audit <path>` | Scan code you did not write, in untrusted mode: in-tree `.hunterkai/` settings are ignored and listed in the coverage ledger. |
| `hunterkai check [path]` | Check what you are about to push: the findings that your changes open or touch, those that are not committed yet included, and what to do with them. HunterKai chooses what to compare with; `--since <revision>` names it. See [Check before you push](#check-before-you-push). |
| `hunterkai init [path]` | Ask your coding agents to run `hunterkai check` before they push: shows the rule and where it goes, and writes it into the project after asking (`--yes`: do not ask; `--dry-run`: only show). `--host <claude-code\|codex\|cursor>` writes only what that agent reads, `--all-projects` writes it for all your projects, `--remove` takes it out again. See [The rule for coding agents](#the-rule-for-coding-agents). |
| `hunterkai explain <id>` | Show one finding: what is wrong, the path of the data step by step (a misuse finding has a place and a reason, and no path), and how to fix it. `--full` shows the advice in full, which can add code examples and, for some findings, when they do not apply. `--details` adds the engine's own facts: spec atoms, call edges, the region analysed, ids. `--scan <scan-id>` or `--path <dir>` chooses the scan. |
| `hunterkai handover [path]` | Write the open findings to `hunterkai-fixes.md`, a file your coding agent can work through, after asking (`--yes`: do not ask). `--to <claude-code\|codex\|cursor>` also starts that agent with it, after asking again. `--check` scans again and shows which findings of the last file are left. `--severity <severity>` or `--ids <ids>` chooses the findings, `--output <file>` another place. `hunterkai handoff` is the same command. See [Hand-over to a coding agent](#hand-over-to-a-coding-agent). |
| `hunterkai trust <path>` | Mark a repository trusted. The record is kept in your configuration directory, never in the repository. A command an agent host runs is refused: trusting a repository is a person's decision. `--remove` withdraws the trust, also from a folder that no longer exists; `--list` shows the trusted folders. |
| `hunterkai history [list] [path]` | List the conversation the chat stored for a repository (`--all`: every repository). This version stores none. |
| `hunterkai history delete [path]` | Delete it after asking, then say exactly which files were deleted (`--all`: every repository; `--yes`: do not ask). |
| `hunterkai dismiss <id> --reason <text>` | Dismiss a finding of the latest scan, after you confirm it; the engine writes `.hunterkai/dismissals/<occurrence id>.json` (see [Dismissals and baselines](#dismissals-and-baselines)). `--scan <scan-id>` or `--path <dir>` chooses the scan. `--by <name>` says who dismisses it, `--yes` confirms on a CI run. `--list`, `--remove <id>`. |
| `hunterkai baseline [path]` | Scan and accept the current findings as the repository's baseline, after you confirm it. `--scan <scan-id>` accepts the findings of that scan instead of scanning. `--by <name>` says who accepts them, `--yes` confirms on a CI run. `--show`. |
| `hunterkai verify <bundle \| scan-id>` | Scan a checkout again (`--path`) and compare it with a verify bundle; exit 1 on any difference. `--format text\|json` chooses the output (default `text`; see [Verify bundles](#verify-bundles)). |
| `hunterkai policy [status] [path]` | Show the repository's route policy as a scan finds it, and whether it is in force. `--outside` shows the one kept in your configuration (see [Route inventory and route policy](#route-inventory-and-route-policy)). |
| `hunterkai policy init [path]` | Scan, then write a draft route policy built from the route inventory: suggestions only, marked as a draft (`--outside`, `--force`). |
| `hunterkai policy accept [path]` | Review and accept the route policy, at a terminal only and never when an agent host runs it; writes its acceptance record (`--by <name>`, `--outside`). |
| `hunterkai mcp [serve]` | Serve MCP over stdio for your agent host. |
| `hunterkai mcp install --host <claude-code\|codex\|cursor>` | Register the server with the host (`--dry-run` prints what would run). See [Agent mode](#agent-mode-mcp). |
| `hunterkai config [get\|set\|unset\|path]` | Provider settings, keys, the development engine path, and whether HunterKai asks npm for newer versions. |
| `hunterkai version` | Versions, and whether an undamaged engine is installed. |

Options of `scan` and `audit`:

| Option | Meaning |
|---|---|
| `--format text\|json\|sarif\|md` | Report format (default `text`). |
| `--output <file>` | The engine writes the report there instead of standard output. A file is written completely or not at all, and keeps its permissions. A named pipe, a device or `/dev/stdout` is written to as it is. A folder, a socket, standard input, a descriptor that is not open or a file in a folder that does not exist is refused before the scan, with exit code 3. |
| `--show <tiers>` | List every finding of these tiers; others are counts. Without it a report lists at most five entries of a rule and twenty entries of candidates, and says exactly how many it leaves out. Candidates that start at the same source line are one entry. |
| `--routes` | List the routes HunterKai found, with the checks it recognised on them. Without it a text report says how many there are, and a diff scan does not mention them. |
| `--fail-on <tiers>` | Exit with status 1 when an open finding is in one of these tiers. The list is exact: name the stronger tiers too, or a candidate that a model raised to `validated` no longer counts. In a diff scan only new findings count, and the default is `candidate` and every stronger tier. A diff scan also fails when an ignore rule of the repository hides a changed source file from it. |
| `--sarif-include <tiers>` | Tiers emitted as SARIF results. |
| `--diff <base>` | Diff scan against a Git revision (see [Diff scans in CI](#diff-scans-in-ci)). |
| `--changed-files <file>` | Diff scan against a list of changed paths, one per line, relative to the scanned directory. A list that `git diff --name-only` or PowerShell wrote is read too, with names in quotes or in UTF-16. The report names the first paths that are no file of the scan. |
| `--base-results <file>` | With `--diff` or `--changed-files`: the JSON report of a scan of the base. A finding it holds is new only when [more is wrong with it now](#diff-scans-in-ci). |
| `--audit` | (`scan` only) Untrusted mode, as `hunterkai audit`. |
| `--byok` | Experimental: judge candidates with your own provider key. |
| `--budget <usd>` | BYOK spending limit for this scan (default 10). |
| `--skeptic` | With `--byok`: also run the skeptic pass for this scan (off by default; see [BYOK](#bring-your-own-key-byok)). |
| `--no-skeptic` | With `--byok`: skip the skeptic pass for this scan, whatever `byok.skeptic` says. |
| `--allow-stale-prices` | Accept a price table that is 90 or more days old, for this run only (see [Prices](#bring-your-own-key-byok)). |
| `--include-tests` | List findings in test, fixture or example code too, and let them match `--fail-on` (see [Test code](#test-code)). |
| `--bundle <file>` | Also write the scan's verify bundle to this file. |

Tier lists are comma-separated tier names as the engine writes them (`validated`,
`validated-policy`, `misuse-present`, `candidate`, `agent-observed`, `plausible`, `assist`,
`unresolved`, `suppressed`), or `all` or `none`. Engine-only flow results are "candidate, not yet
judged". No finding gets `validated-policy` in this version: a route that breaks a policy you accepted
is `plausible`.

Some rules are held for review, because in our own trials AI assistants called more of their findings
false alarms than real ones. In this version they are:

| Held | Rules |
|---|---|
| All findings | data flows: `py.path-traversal`, `py.ssrf`, `py.open-redirect`, `js.open-redirect`, `py.mass-assignment`, `js.mass-assignment` |
| | secrets: `py.hardcoded-secret`, `js.hardcoded-secret`, `config.hardcoded-secret`, `secret.private-key`, `js.published-fallback-secret` |
| | other local rules: `py.weak-hash`, `js.weak-hash`, `py.insecure-random`, `js.insecure-random`, `py.tls-unverified-context`, `js.tls-verify-disabled`, `py.jwt-verify-disabled`, `js.jose-decode-without-verify`, `py.csrf-disabled`, `js.cors-credentials-any-origin`, `js.regex-redos`, `py.django-debug`, `py.flask-debug`, `gha.script-injection`, `gha.untrusted-checkout` |
| Through functions | `py.sql-injection`, `js.sql-injection`, `py.command-injection`, `py.code-injection`, `py.redos`, `js.path-traversal` |

Their findings are at most `plausible`, with the blocking cause `held-rule`: the report counts them
and names the rules in one line, `--show plausible` lists them (`--sarif-include plausible` in
SARIF), JSON keeps them, `explain` explains them, and `--fail-on` counts them only when it names
`plausible`. When the report goes to a file, or is JSON or SARIF, the scan says that line on standard
error.

A rule that is held through functions is held only for findings that pass through several functions: every
way of the data to the dangerous call hands it to another function of the project. Its direct findings stay
listed, and the report names the rule. A finding stays listed when one of its ways is direct, even if its
evidence shows a shorter way through a function.

A coding agent also gets the held findings without asking, in a part of their own called "Less sure": from
[`check`](#check-before-you-push) and in a [hand-over](#hand-over-to-a-coding-agent). It has to read the
code of each one, because most of them are likely to be false alarms.

On a terminal, the lines of a text report, of an explanation and of what `verify` and `policy` print
break between words at the width of the window. The code of an example stays as it is, so that you can
copy it. A pipe and a file get the text as it was rendered.

Exit codes: `0` success and nothing matched `--fail-on`; `1` a finding matched `--fail-on` (in a
diff scan, a new one, and by default there a candidate or a stronger tier), an ignore rule of the
repository hid a changed source file from `check` or from a diff scan (except with `--fail-on none`),
`check` found something new or a file that Git holds in another version than the disk,
`verify` found a difference, or `handover` compared a new scan with its last file and something of it is
left or HunterKai cannot tell; `2` usage or configuration error, or a dismissal or baseline refused
without a confirmation; `3` HunterKai could not complete (engine missing or refused,
crash, I/O error, output that cannot be written), a stage of the scan failed, a call to the model of
`--byok` failed while `--fail-on` names `validated`, such calls failed and no candidate could be judged
while `--fail-on` names any tier, or a full scan with `--fail-on` found no Python or
JavaScript/TypeScript file. A diff scan whose change holds no such file ends with `0`.

When a stage of a scan fails, for example the search for data flows, or when the analysis crashes on
more source files than it finishes, HunterKai still writes the report, says on standard error what
failed, and ends with `3`, because findings may be missing. It ends with `1` when a finding matched
`--fail-on` all the same. `hunterkai baseline` and `hunterkai policy init` write nothing from such a
scan. A file that could not be read or parsed, or one on which the analysis crashed while it finished at
least as many others, does not change the exit code; the report counts it. Nor does a reader that stops
early, as in `hunterkai scan | head`: the rest of the output is dropped.

**A work limit** that the scan reached does not change the exit code either, and findings can be missing
then. The coverage ledger in the JSON report names the limit as `capped`. The text report says it only
in some cases: it counts the files that a limit cut off, but it says that a limit stopped a stage of
the scan only when the scan has no finding at all.

**A file can be read only in part,** for example when it has code that HunterKai's parser could not
read. That can be a mistake in the code, or a valid form of TypeScript or JSX that the parser does not
know. A file also counts as partly read when it declares an encoding that can change its code, when a
name in it is written with escapes (JavaScript) or in another form of its letters (Python), or when it
has JavaScript that a script reads in another way than HunterKai does, such as `<!--` behind an
expression. Flows are followed through such names; the local rules do not recognise them. The JSON
report names every such file and the reason. The text report counts them, and names five at most when it
lists no finding.

## Diff scans in CI

`--diff <base>` analyses the whole tree, because flows cross files, then lists only the findings
whose evidence touches a line or file changed since the merge base of `<base>` and `HEAD`.
`--fail-on` then counts new, open findings only: by default candidates and every stronger tier.
With `--base-results <file>` (the `--format json` report of a scan of the base, if CI keeps one),
a finding that report lists is not new, and, when it lists every finding of the base, one it
lacks is new even when its evidence lies outside the change. A finding it lists still counts as new
when more is wrong now: when its data also comes from a place the report does not list for it, such as
a new route that calls an old query, or when the report has it only as Plausible, or only in test
code, and it is more than that now. CI systems that provide a list of changed files can pass it with
`--changed-files <file>` instead.

A change also counts for a finding when it is about what lies between two of its steps: a changed call
from one function of the path to the next one, or lines that were only deleted in between, because they
may have protected the data. The scan names the places from which a change lets data into an old
finding. A check that a change removes in front of a route is not reported this way: a
[route policy](#route-inventory-and-route-policy) reports it.

Some new ways into an old finding are missed. Without `--base-results` HunterKai looks for the change
in the function around each place: on the line of the place, on the line of its call to a function on
the path the finding shows, or as lines that were only deleted between the two. A change further away,
such as a helper that no longer checks what a page hands it, or a line between the two that is
written differently, is seen only with `--base-results`: keep the report of the base when your job must
stop such a change. With or without it, HunterKai keeps eight places for each finding besides its
source, and one way from each, so a ninth place, or a second way from the same place, can be missed.

The report names the changed source files the scan left out, with the reason. When an ignore rule of the
repository hides one, the run fails whatever its findings are, because whoever writes a change can write
such a rule too. A changed minified file (also a bundler's packed chunk with a content hash in its
name), vendored folder or symbolic link is named and fails nothing. A minified script is only searched
for keys of known formats, and such a key counts like any other finding. A folder that the change makes
a virtual environment, with a `pyvenv.cfg` and an activation script, is named and fails nothing either:
the scan leaves such a folder out, also the files in it that the change does not touch, so all its
source files are counted. The same goes for a changed workflow file that HunterKai could not read
completely. It gives up a workflow file with thousands of nested brackets after two minutes and lists it
as not analysed.

The same diff scan against a Git base runs from the interactive app (`/scan --diff <base>`) and
from your agent host (the MCP `scan` tool's `diff`), with the same check of the base and the same
Git.

Git only reads the repository's history: no hook, filter, diff driver, fsmonitor or credential
helper of the repository runs, and nothing is fetched.

**The result is only as reliable as the repository's history.** Whoever controls a `.git` directory
can make a change look old, so scan a repository that reached you with its `.git` inside, such as an
archive or a shared folder, without `--diff`. A hostile `.git` can also name files outside the
repository for Git to read. In an untrusted scan HunterKai therefore checks the `.git` directory
itself first, and does not start Git when it is a file or a link, holds a symbolic link, includes
another configuration file, moves the working tree or borrows objects from another place. The base
is then unavailable, with the reason. This also applies to your own linked worktrees, submodules and
clones that borrow objects. To compare them, run `hunterkai trust` on them: Git then reads the files
their `.git` names, also on a network share.

When the base cannot be read (no Git, a shallow clone without the merge base, an untrusted
repository whose `.git` leads elsewhere), the report says so, lists every finding, and every finding
counts as new; it never says "no new findings" without having read the base.

[HunterKai in continuous integration](continuous-integration.md) has a GitHub Actions job for pull
requests, the ways in which a pull request can hide code from it, and the upload to code scanning.

## Check before you push

`hunterkai check [path]` answers one question: is there anything to look at in what I am about to
push? It is a diff scan for which nobody has to name a base. It asks nothing, so [your coding
agent](coding-agents.md) can run it, and a person can use it too.

**What it compares with.** The revision you name with `--since <revision>`. Without it, the last commit
of your current branch that is pushed already, so that everything a push sends is checked:

- A commit is pushed when a branch of one of your remotes holds it, whichever branch that is. HunterKai
  fetches nothing: the branches are as your last `git fetch` or `git push` left them. The answer names
  the branch. If you push to another remote than that, name what it has with `--since`.
- **When nothing is pushed yet,** as before the first push of a project, everything is checked. With
  `--since HEAD`, only what is not committed yet is. Without any remote, a local branch counts that your
  current branch follows.
- **When everything is pushed,** a pull request may be next. Then the whole branch is compared with the
  main branch: the one your remote names, or else `main`, or else `master`. When HunterKai knows none of
  them, the answer says that you have to name it with `--since`.

**What counts as a change.** Everything on disk that is not in that base: commits, staged and unstaged
changes, and new files, also when Git does not know them yet. Files that the ignore rules of your
repository name do not count, because no push sends them: the answer only says how many findings lie in
them. An ignore file that you keep for all your projects is not read, so a file that only this one names
does count. A file that was renamed or moved counts as a new one, so what HunterKai found in it before is
listed again.

**What a push sends has to be what was checked.** `check` reads the files on disk, and a push sends
commits. So it does not pass while your last commit or the index holds another version of a changed file
than the disk, for example after a repair that is not committed. It names the files: commit, then check
again. It looks at the last commit only. A secret that one commit added and a later one took out is still
in what you push.

**What it prints.** What was compared, and how many changed files of code and settings were read (a text
or a style sheet does not count); each finding with its evidence, how to fix it and when it is done, as in
a [hand-over](#hand-over-to-a-coding-agent) but shorter; what to do with them; under "Less sure", the
findings that HunterKai could not decide and then those of rules that are [held for review](#commands),
each with the reason and its code in short; and the changed files that were not read in full. A folder that
the scan left out as a whole, such as installed packages, is named there when code that Git holds in it
changed, and so is a submodule that is at another commit, which you check on its own. A new file in a
left-out folder is not named before you add it to Git. In a folder with several hundred thousand files,
`check` cannot name what was not read, and the answer says so. The answer shows at most 30 listed findings, the most severe first, and stays below
24,000 characters. The listed findings get their room first: the part "Less sure" takes from them only what
it needs to name a few of its findings in one line each and to count the others. It shows their code where
there is room left, in at most half of the answer. Listed findings that have no room in full are named in
one line, or counted. What is only counted stands beside the command that lists it.

**How it ends.** `0` when nothing is new, `1` when there is a finding to look at, when Git holds another
version of a changed file than the disk or when an ignore rule of the repository hides a changed source
file, `2` for wrong usage, and `3` when HunterKai could not check:
there is no Git, the base cannot be read, a stage of the scan failed, a folder with code of the project
cannot be opened, another scan of the folder goes on for more than half a minute, or it may not write to
its [state directory](#the-state-directory), as in the sandbox of an agent. It then never says that
nothing is new, and tells you what you can do. A finding that HunterKai could not decide, or of a rule
held for review, does not change how it ends. Read their code all the same: any of them can be real. The
last line says the same in words, such as `Result: something to look at before you push (exit
code 1)`, so nobody needs a second command to see how it ended.

- **Nothing new does not mean that the code is secure.** `check` also has the limits of a [diff
  scan](#diff-scans-in-ci): a change that takes a check out of a function can open a finding that it does
  not touch. The answer says how many findings of the folder the change does not touch.
- **A finding that is no real problem can be listed again.** `check` keeps no list of what you decided.
  After you pushed it, it comes back only when the whole branch is compared.
- **A finding that somebody closed does not count**, also when your change brings that decision with it.
  In a folder that you trust, a [dismissal, a `hunterkai: ignore` comment and the
  baseline](#dismissals-and-baselines) close findings. The answer says how many findings of the change
  they close, and names the command that lists them.
- **Only the folder you name is checked.** In a folder below the top of the repository, the answer says
  that changes elsewhere were not.
- **A linked worktree, a submodule or a clone that borrows objects** is checked after you ran `hunterkai
  trust` on it, because its `.git` leads out of the folder.

## The rule for coding agents

`hunterkai init [path]` writes a short rule that asks your coding agent to run `hunterkai check` once
before it pushes, to read the code of each finding before it changes anything, and to tell you what is
left. Read the text before you agree: the command shows all of it, and it is the same for every project.

| Written to | Read by |
|---|---|
| `.claude/rules/hunterkai.md`, a file of its own | Claude Code |
| `AGENTS.md`, a section between two comments that say `hunterkai:begin` and `hunterkai:end` | Codex, Cursor (now Grok Build) and other agents that read this file |

- **It asks before it writes**, and shows every place and the whole text first. Without a terminal it
  writes nothing unless you pass `--yes`. `--dry-run` only shows, and `--host` keeps to one agent.
- **What else is in your `AGENTS.md` stays as it is, to the byte.** Running the command again changes
  nothing when the text is the same. Otherwise it puts the text of this version in the place of the
  earlier one.
- **`--remove` takes out what it wrote**: the section, and a file or folder that it made and that holds
  nothing else.
- **What stands between the two comments belongs to HunterKai, so keep your own lines outside.** When
  somebody wrote there, or a project came with other words there, the command says so before it asks: all
  lines between the comments go with a yes. With `--yes` it leaves such a file alone.
- **`--all-projects` writes for all your projects** instead of one: into `~/.claude/rules/hunterkai.md`
  (or `$CLAUDE_CONFIG_DIR/rules/`) and `~/.codex/AGENTS.md` (or `$CODEX_HOME/AGENTS.md`), each only when
  that agent's folder is there. Cursor keeps such rules in its app, so the command shows you the text to
  paste.
- **Some files are left alone:** a link or a file behind one, a file that is not UTF-8 or is larger than
  1 MB, one that you may not change, and one in which the two comments do not show where the section is.
  The command says why, and shows the text so that you can paste it yourself.

It ends with `0` when it is done, when there is nothing to do and when you say no, with `2` for wrong
usage or when it had to ask and there is no terminal, and with `3` when a place could not be changed or
the agent you named has no folder for the rule.

The rule is a request. An agent can overlook it or decide against it, so it does not take the place of a
[diff scan in CI](#diff-scans-in-ci). HunterKai changes no permission and no setting of an agent.

## Interactive app

Run `hunterkai` with no command in a terminal, in the folder of your project. When standard input or
output is not a terminal, `TERM=dumb` or `CI` is set, it prints the help instead, with one line
saying why the app did not open.

Every screen says which keys work on it, and Enter does the next step. You do not have to know a
command: type `/` to see them all.

- **First start:** what HunterKai does and never does, what it asks npm once a day, and one question:
  *Scan this folder now?* Enter scans. *Look at the settings first* asks whether you trust the folder
  and how you want to use HunterKai: offline, or inside your agent host over MCP. `/setup` asks the
  same at any time. A folder counts as not trusted until you say so, and the settings for HunterKai
  that it brings itself, for example findings that somebody dismissed, do not count until then. Your
  home folder cannot be scanned as a whole, because HunterKai keeps its own records there: start the
  app in the folder of a project, or type `/scan` and its path.
- **Later starts:** the app says when this folder was last scanned, by whichever command, and how many
  findings that scan has. Enter opens them. When files changed since, the app names them, and Enter
  scans again.
- **What to do next:** below the input box stands a menu. *Hunt* scans this folder (*Hunt again* when it
  was scanned before). *Last results* opens the findings of the last scan, or says which files were read
  when it has none. *Settings* opens the setup. *Fix with my agent* gives the findings to your coding
  agent when there are some to give. Otherwise *Connect my agent* offers to register HunterKai with
  Claude Code, Codex or Cursor. After that it asks whether this agent shall check its changes before it
  pushes, in all your projects, and writes [the rule](#the-rule-for-coding-agents) for that only after a
  yes. Once you have chosen an agent, *Change my agent* says which one it is and lets you choose another.
  The arrows move and Enter does what is chosen; everything you type goes into the input box. Once you
  have sent a line, the commands stand there instead, and the arrows walk through the lines you typed.
- **While it scans,** the app lists the stages of the scan, with the number of files once the engine has
  counted them, and the time that has passed. The bar shows how much of the code has been read. How long
  the other stages take is not known, so a claw mark runs along the bar then and there is no percentage.
  Esc stops the scan. The results open by themselves when it is done. While you are typing they do not:
  the app then names the first findings above your line, and `/findings` lists all of them.
- **The list of findings** has the ones to read first at the top, the most severe first: the open
  findings that a report lists by default. Then come the ones HunterKai is less sure of, and at the end
  those that were closed. Each says how bad it is, what it is, where, and how sure HunterKai is. Its
  first lines say how many findings there are, which code was read, and what could mislead you, for
  example a file that was read only in part. Where there is room, a bar for each severity shows how many
  findings there are to read first. A list that is longer than the window says how many findings are
  below. A scan that read no code, or could not read any of it, says that nothing was checked.
- **One finding** (Enter): what is wrong; the evidence, for a path as a line that leads from where the
  data enters to the dangerous call, with the code and the place of each step; what may make it
  harmless, for example a condition that HunterKai could not decide; and how to fix it. `e` shows the
  engine's own record with the names the reports use.

The word beside a finding says how sure HunterKai is. The app explains it below the list:

| Word | What it means | Name in a report |
|---|---|---|
| possible | Outside data reaches a dangerous call. HunterKai has not judged it. | candidate, not yet judged |
| risky line | The line is there. Whether it does harm depends on where and how the code runs. | misuse present |
| less sure | Something keeps HunterKai from being surer, and the app says what. | Plausible |
| agent agrees | A coding agent judged the path, and HunterKai checked its claims. | agent-observed |

None of them says that the weakness is proven, and a list without findings does not mean the code is
secure.

**What you can do with the results.** The same keys work on the list and on the page of one finding:

| Key | Command | What it does |
|---|---|---|
| `a` | `/handover` | Gives findings to your coding agent: the ones to read first, the ones you searched for, or the one you are reading. When there are none to read first, it gives the ones HunterKai is less sure of. Unless you searched or are reading one, those of rules that are [held for review](#commands) come last, in a part of their own, as many as there is room for. The app offers the agents it finds on this computer, shows what it writes and starts, and asks before it does either. Before the first agent in a folder it also asks whether you trust the code there, because an agent can run programs of the project. See [Hand-over to a coding agent](#hand-over-to-a-coding-agent). |
| `w` | `/handover file` | Only writes them to `hunterkai-fixes.md`, for an agent that you start yourself. |
| `d` | `/dismiss <id> <reason>` | Closes a finding that is harmless. It asks for the reason, shows what it writes, your user name on this computer included, and asks. On a dismissed finding the same key shows who dismissed it and why, and opens it again after a yes. |
| `s` | `/scan` | Scans again. The results then say what became of the open findings of the scan before that read code, and which ones are new. `c` shows each of them. |
| `f` | | Finds findings by a word: a folder, a kind, a severity. |

When the agent has ended, HunterKai goes on in your terminal: it scans again and shows which of the
findings it handed over are no longer found, which are still found, and about which it cannot tell, and
which findings are new. `c` on the list shows this again, and `/handover check` does the same at any
time. When you started the agent yourself, come back to the app when it is done and press Enter.

HunterKai writes nothing into your folder, and starts no agent, before you say yes. A question that is
longer than your window scrolls, and a yes counts only after its last row. When you hand findings over
and a `hunterkai-fixes.md` that it has no record of writing stands there already, the app says so: that
file may have come with the project, so do not give it to an agent.

- **Which files were read:** `/coverage` names the files and folders that were not read, each with the
  reason: code the parser could not read, a limit, a folder of installed packages. `/coverage details`
  shows the engine's own record, with its counts and layers.
- **Another folder:** `/scan` and `/audit` take its path, which can hold spaces, with or without
  quotes around it, and begin with `~`: `/scan ~/work/my shop`.
- **Commands:** `/scan [path] [--diff <base>]`, `/findings`, `/handover [<id>|file|check]`,
  `/dismiss <id> <reason>` (and `/dismiss list`, `/dismiss remove <id>`), `/coverage [details]`,
  `/explain <id>`, `/audit`, `/setup`, `/mode`, `/routes`, `/policy`, `/baseline` (and
  `/baseline show`), `/verify`, `/help`, `/clear` and `/exit`. `/handover`, `/dismiss`, `/baseline`,
  `/policy draft` and `/policy accept` show what they would write and ask first; only `y` writes.
  `/dismiss remove <id>` does not ask: it deletes the dismissal and names the file it was in.
- **More keys:** the arrows or `j` and `k` move, PgUp and PgDn go on by a page, `g` and `G` go to the
  first and the last finding, `n` and `p` to the next and the one before while you read one, and Esc
  goes back. Ctrl+C twice leaves the app. The results are kept for the next start.
- **Diff scans:** `/scan --diff origin/main` (or `/audit <path> --diff <base>`) analyses the whole
  tree and lists the findings whose evidence touches what changed since the merge base, as
  `hunterkai scan --diff` does: the same check of the base, the same Git, which only reads history.
  `/findings` then lists the selected findings.
- **Routes:** `/routes` lists the last scan's route inventory, 20 routes a page (`/routes 2`,
  `/routes next`, `/routes prev`): each route's method and path, its handler, the checks found on
  its way to the handler (`none recognised` when it knows none of them), the objects it reads by a
  request key, and the Assist pointers about it.
  `/routes pointers` lists the ranked pointers. Routes are facts for review and pointers are
  review pointers: neither is a finding. Every repository string is escaped.
- **Route policy:** `/policy` shows the repository's route policy as a scan finds it (`/policy
  outside`: the one kept in your configuration). `/policy draft` writes the draft the engine builds
  from the last scan's inventory, after asking, and never over an existing policy unless you say
  `/policy draft replace`. `/policy accept` shows the policy as the engine reads it and, on `y`,
  writes the acceptance record; it is a person's step, refused when an agent host's marker
  (`CLAUDECODE`, `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED`, `CURSOR_AGENT`) is set, as
  `/dismiss` is.
- **Modes:** the app offers `offline` and `agent`. If you saved an own-key or local mode with another
  version, the app works offline here and leaves your settings as they are; `/mode offline` saves
  offline for good.
- **Colours:** `NO_COLOR=1` turns them off. No screen needs them: every mark is a word or a sign as well.
- **Movement and screen readers:** the claw mark is drawn in less than half a second when the app opens,
  and moves only while a scan runs. With `INK_SCREEN_READER=true` nothing moves, the app draws no
  frames, no bars and no large logo, and one line says what a scan is doing.

## Chat and `/fix`

Chat with a model and `/fix`, which proposes a change to the code, are not in this version, and no setting
switches them on. The app says so when you type a question or `/fix`, and sends nothing. `/model` and
`/budget` answer the same way, and the option `hunterkai --allow-stale-prices` has no use without them.

## Bring your own key (BYOK)

> **Experimental, and off unless you ask for it.** A model judge can raise a candidate only when
> its claims are consistent with the engine's evidence, which does not prove the finding real, and
> it can hide one only through an objection the engine certifies, which never happens in this version. We
> have tried the judge only on small public training applications, which says nothing about how good it is
> on your code.

```
export HUNTERKAI_ANTHROPIC_API_KEY=...      # or: hunterkai config set keys.anthropic -
hunterkai scan . --byok --budget 5
```

- **Providers:** the Anthropic Messages API (default model `claude-opus-5-6`), or any
  OpenAI-compatible Chat Completions API (`hunterkai config set byok.provider openai`,
  `byok.model`, and `byok.base_url` for a server other than OpenAI's).
- **Another Claude model:** `hunterkai config set byok.model <model id>`. Claude Opus 5.6 needs 30-day data
  retention at Anthropic, unless your organisation qualifies to use it with zero data retention. An
  organisation with zero data retention that does not qualify sets `claude-opus-5-5`. `claude-sonnet-5-6`
  costs half as much per token as either. HunterKai sends no effort setting, so each model runs at its
  provider's default.
- **Prices:** every call is priced from a dated price table before it is sent; a call that cannot
  be priced is not sent. HunterKai warns when the table is 30 or more days old, and refuses it once it is
  90 days old; the message says what to do. In order of preference: update HunterKai
  (a newer release may ship a newer table); or use a table of your own (copy the shipped
  `prices.json`, enter each model's current prices from your provider's price list, set its `date`
  to the day you took them, and run `hunterkai config set prices.file <absolute path>`); or, for one
  run only, accept the old prices with `hunterkai scan --byok --allow-stale-prices`. With
  `prices.allow_stale` set to true in your configuration, an old table is always used, with the
  warning. Costs and the budget are then computed from prices that may be out of date. The same rule
  applies to a table of your own. HunterKai never changes a table's date for you.
- **Budget:** each call reserves its worst-case cost first: (input bytes + maximum output tokens)
  at the table's prices, times a margin. A call is sent only while spent plus reserved stays within
  `--budget`; one that does not fit while other calls hold reservations waits for them, and ends
  not judged (`budget`) only when it does not fit on its own. When the call ends, the reservation
  settles to the billed usage, or stays booked in full when the provider may have billed without
  reporting usage: after a timeout, a network error (an unreachable provider included), a response
  that was cut or cannot be read, an answer without usable token counts, a server error (HTTP 5xx,
  except 503 and 529, which say that the provider is overloaded) or a call that you cancelled. When a
  call fails and the budget then has no room to try it again, its candidate ends not judged because of
  the provider (`provider_error`), not because of the budget. When the budget has no room for even one
  call, nothing is judged, and the scan names the smallest `--budget` that has; a lower
  `byok.max_output_tokens` makes room too. At its default of 16,000 tokens, one call needs more than
  $0.35 with Claude Opus 5.6 and more than $0.17 with Claude Sonnet 5.6.
- **Hunter:** for each candidate the model gets the engine's redacted slice, headed by every id a
  claim cites (the scan, the source and sink nodes, the witness, the class, the source spec atoms
  and the sink position), and answers with typed claim atoms. The engine raises a candidate to
  Validated only when the four required claims (`flows`, `source_controlled`,
  `reaches_position`, `no_class_sanitizer`) all verify and no other atom fails, and, when the
  candidate's path holds a check the engine cannot rule out as a guard, an `unguarded` atom
  verifies too. It cannot on such a path, so the candidate is not raised, and the engine names the
  first check. Such candidates are judged after all others, and the run says how many there are.
- **Asked again once:** an answer that leaves out a required claim (and does not decline) gets
  one follow-up turn in the same conversation, naming the missing claims with their exact shapes.
  It is reserved, priced and counted like any call. Whatever the second answer holds is submitted.
- **Unconfirmed is not hidden:** a candidate the model declined, whose claims are incomplete or do
  not all verify, or whose path holds a check that may be a guard stays a candidate, listed by
  default as "candidate, judged, not raised" (blocking cause `judge-unconfirmed`).
- **Skeptic (off unless you ask for it):** with `--skeptic`, or `hunterkai config set byok.skeptic
  true`, one more call, sent alongside the hunter's, asks the model for one concrete reason the
  flow is not dangerous, at one node of the slice (`sanitizer`, `guard`, `source-not-controlled`
  or `sink-not-dangerous`), or for no objection. **In this version every objection is a dispute:** the
  finding keeps the hunter's outcome and stays listed, with the place the model cited and why the engine
  could not certify the objection (JSON and SARIF carry it as `dispute` and `hk.dispute`). The engine
  certifies an objection only from its own facts, which no analysis records yet: a guard whose check it
  knows decides whether the sink runs and that its check models accept for the class, or a sanitizer call
  whose result carries the value and that its models accept for the class. A certified objection would make
  the finding Unresolved (blocking cause `judge-objection`): no longer listed by default, but kept in JSON
  and SARIF (as a review result). An objection at a node off the evidence path is refused by the
  engine, recorded, and changes nothing; one that cites another scan id than the slice's is not
  judged (`invalid_output`). The skeptic shares the scan's budget and calls in flight;
  `--no-skeptic` turns it off for one scan when `byok.skeptic` is true. The engine always records
  a candidate's hunter answer before its skeptic answer.
- **Pacing:** at most `byok.concurrency` calls are in flight (default 4, 1 to 16). A rate limit or
  an overload halves that (never below one), and every 4 successful calls in a row add one back. A
  call is retried up to three times after a rate limit, an overload, a server or a network error:
  2, 4 and 8 s apart, or after the provider's Retry-After (at most 60 s). After 3 network or server
  failures in a row, calls wait and one probe call goes out 30 s later; if it fails too, nothing
  more is sent, the candidates left end not judged (`provider_error`), and the run says so in one
  line.
- **Errors that every call would get end the run:** no more calls are sent once the provider refuses
  the key (HTTP 401, or 403 before it has answered any call); gives the calls about two candidates
  the same client error, with no call answered in between (no credit left, an unknown model); asks
  with its Retry-After to wait more than 60 s (a spending limit, for example); or stays rate limited
  or overloaded through all retries for 3 candidates in a row. One line shows the provider's message
  and, for a refused key or a repeated error, where the key came from and how to set another; for a
  repeated error it names the model too, and how to choose another. Calls in flight still finish and
  their answers are used; the candidates left end not judged (`provider_error`).
- **Exit status:** a scan with `--fail-on` (a diff scan always has one) ends with `3`, after its
  report, when no finding matched and none of the candidates could be judged because calls to the
  provider failed. When `--fail-on` names `validated`, one such candidate is enough (see below).
  Without `--fail-on` it ends with `0`.
- **One bad answer never ends the run:** an answer the engine refuses as malformed (it records
  nothing of it) is recorded as not judged, `invalid_output`, with what the call cost, and the run
  goes on.
- **Answers are read strictly:** an answer must hold exactly one JSON object, bare, inside prose
  or in one code block. No object, two objects, a code block that is not closed or a second code
  block is not judged (`invalid_output`). Neither is an answer that the provider cut, because the
  output limit (`byok.max_output_tokens`) was reached or the model's context window was full, or that
  it reports as off its schema, even when what arrived can be read. The run says why. Each claim atom
  must have its exact shape, with two exceptions. A malformed `judgement_note` or `path_feasible`
  atom, which decides nothing, is left out, and the run says so. And one atom without its list is read
  as a list of one when it is the whole answer.
- **Answers that were not used stay with you:** their text is never printed, sent or reported. It
  is kept, with secrets masked and at most 64 KiB of each answer (1 MiB per scan), in
  `<state>/byok/rejected-answers/<repository key>/<scan id>.jsonl`, a file only you can read
  (0600, in a 0700 directory); the newest 20 scans of each repository are kept. The run says how
  many it kept, and where.
- **Receipt:** after the run the CLI prints what was spent (for each role too), the tokens, the
  calls and retries, the follow-up turns, how many candidates were judged, and what the skeptic
  answered. Then a summary counts the candidates: raised, still candidates (judged but not
  raised: the model declined, the checks on the path kept a complete claim from a raise, or the
  kinds of atoms the engine refused or the answers left out), objected to (Unresolved by an
  objection the engine certified, with how to list them), and not judged, with the reasons; and
  the skeptic's disputes and refused objections. Then one line for each candidate not raised says
  why (the first 50, then how many more). The receipt, the summary and these lines count the same
  candidate outcomes, so they always agree.
- **Every candidate ends in exactly one state:** judged, or not judged with one reason: `budget`,
  `provider_error`, `refused`, `invalid_output`, `timeout` or `cancelled`. With the skeptic on, it
  also ends in exactly one skeptic state: an objection certified, a dispute, an objection refused,
  no objection, or not judged with one reason. When `--fail-on` names `validated` and a call to the
  model failed, timed out or was cancelled for a candidate that could count, the scan ends with `3`,
  because that candidate was not judged as asked. The reasons `budget`, `refused` and
  `invalid_output` do not change the exit code, so name `candidate` too if a candidate without a
  judgement must fail the job.
- **What a raise or an objection means:** a raise says only that a model's claims are consistent
  with the engine's evidence, not that a finding is real. HunterKai prints no precision figure for
  it.
- **What is sent:** the engine's slice of each candidate, with fixed instructions. A slice is the
  code around the path, with the comments HunterKai recognises dropped, the string literals it
  recognises replaced and detected secrets masked. This is not a guarantee. Sent as written are the
  names in the code (of variables, functions, properties and imported modules), its numbers and
  structure, text inside JSX, and text in a literal or comment HunterKai does not recognise. Examples
  are the further lines of a string in ordinary quotes, a regular expression right after a closing
  bracket and what follows it on the line, what follows a closing JSX tag on the line, the format part
  of an f-string, and in some files template strings. What HunterKai writes above the code quotes
  nothing of it and names no file.
- **Time limit of a call:** a call without an answer after 300 seconds has timed out. It is booked at its
  worst case and not sent again. `byok.timeout_ms` can make this time shorter, not longer.
- **Refusals are reported as refusals:** no request asks the provider to fall back to another
  model, because every call must be priced against the one model you chose. When the provider names a
  category it documents (`cyber`, for example), the run shows it.

## Agent mode (MCP)

```
hunterkai mcp install --host claude-code   # runs: claude mcp add --transport stdio --scope user hunterkai -- <node> <cli> mcp
hunterkai mcp install --host codex         # runs: codex mcp add hunterkai -- <node> <cli> mcp
hunterkai mcp install --host cursor        # adds mcpServers.hunterkai to ~/.cursor/mcp.json
```

[HunterKai with your coding agent](coding-agents.md) has the steps for each host: how to check the
connection, a first prompt and how to remove it.

Registration follows each host's own documentation, with the absolute paths of Node.js and of this
CLI. Claude Code and Codex register through their own command, which adds only the `hunterkai`
server: Claude Code keeps user-scope servers in `~/.claude.json` by default and refuses a name that
is already registered (`claude mcp remove hunterkai --scope user` removes the old registration
before you install again); Codex keeps them in `~/.codex/config.toml` by default, under
`[mcp_servers.hunterkai]`, and replaces that whole entry, your own settings in it included, when you
install again. For Cursor, HunterKai adds or replaces only its own
`mcpServers.hunterkai` entry (`{"type": "stdio", "command", "args"}`) and writes every other key
and server back unchanged; when that file is a symbolic link, the file it links to is rewritten
and the link kept. Each run prints the command it ran with the host's own answer, or the
file it wrote with whether it added or replaced the entry; `--dry-run` shows it without changing
anything. The last line names [`hunterkai init`](#the-rule-for-coding-agents), which asks the agent to
check its changes before it pushes. `hunterkai mcp install` starts the host's own command in your home
folder, not in the current folder, and on Windows tells `cmd.exe` not to look for programs in the
current folder. A copy of HunterKai in the `npx` cache or in a project's `node_modules` is not
registered: install it with `npm install -g hunterkai` first. `~/.cursor/mcp.json` can hold other
servers' keys: HunterKai reads that file and writes it back, and never prints another server's entry.

In agent mode the agent does its own work: it reads code itself, besides the evidence HunterKai
returns, and sends what it reads to its own provider, under your account with that provider.

The tools, in the order a host uses them (the server also sends this workflow to the host as its
instructions):

| Tool | What it does |
|---|---|
| `scan`, `scan_status` | Scan a directory (offline, never running the code); `scan` waits up to about 20 seconds. When the scan has ended by then, it returns the result with its `scan_id`; otherwise it returns the `scan_id`, and `scan_status` says when the scan is done. With `diff` (a Git base revision, checked as `--diff` checks it) it is a diff scan, and `top_candidates` and `report` list the findings it selected. |
| `top_candidates` | The engine-ranked candidates, "candidate, not yet judged", 20 at a time by default, with which of how many it lists and the offset to go on with. With `tier` it lists the Plausible findings instead (`plausible`), each with what keeps it uncertain; only those of them whose rules are [held for review](#commands) (`held`), for a thorough look after the other findings or before a push; or the misuse findings (`misuse-present`). Findings in test code are only counted. The last page of the candidates says how many Plausible findings there are, and how many of these are of held rules. |
| `get_slice` | One candidate's redacted evidence: the witness id and the node ids claims may cite. |
| `expand` | A node's neighbours on the recorded witnesses, with file, line and enclosing function. |
| `guards` | The checks on the way of the data through a node, located, with their position in source order. HunterKai records no control flow yet, so it never says a check dominates a node. |
| `callers` | The calls into a function (by node or function id), the witnesses that enter it, and its route registrations. |
| `validate_finding` | Typed claim atoms for one finding, as its hunter. The engine re-checks each atom and alone decides the tier, by the same rules as for BYOK: all four required claims, verified, give "agent-observed" (never Validated); a decline, a missing claim, a claim that does not verify, or a path that holds a check the engine cannot rule out as a guard leaves it a candidate, listed as one. `get_slice` names the source spec atoms and the position to cite. |
| `object_to_finding` | One objection to a finding, as its skeptic: a node of its slice and what stops the flow there (`sanitizer`, `guard`, `source-not-controlled` or `sink-not-dangerous`). The engine certifies it only from its own facts and models, and then the finding is Unresolved and leaves the default list; any other objection at a node of the slice is recorded as a dispute and the finding stays listed; one at any other node is refused. In this version every objection is a dispute. |
| `list_validated` | The findings the engine raised after re-checking claims. |
| `compare_scans` | After code was changed and scanned again: which findings of an earlier scan of the same folder are no longer found, still found or new, and which HunterKai cannot tell about, with the reason. Without ids it compares the latest scan with the one before it, or with the scan of the last `hunterkai-fixes.md`. A finding of a rule held for review that is still found stands in a line of its own, because leaving it is no failure, unless you gave it to the agent with `--ids`. It starts no scan and refuses scans of two folders. |
| `coverage`, `report` | What the scan covered, with the limits it reached, and the engine-rendered report, which also lists the misuse findings. |
| `routes` | The scan's route inventory, 50 routes at a time: each route's checks and the objects it reads by a request key, the Assist pointers (never findings) and the route policy's state. |

The server also has a prompt, `fix_findings`, for you to choose from the agent's list of commands. It
gives the agent the findings of the last scan as a task: what
[`hunterkai handover`](#hand-over-to-a-coding-agent) writes to a file, as a message, the part "Less sure"
included.

Through these tools a host never writes a finding, a verdict or a ledger, and none of them dismisses a
finding or drafts or accepts a route policy. An agent that can also run commands or edit files can
still change the files in `.hunterkai/`, so review those changes.
There is no shell or file-writing tool, and none that fetches a web address. `scan` takes any local
directory you can read. Give it an absolute path: a relative path is taken from the project folder Claude
Code names and is refused under a host that names none. Network and device paths are refused, also behind a
link. The answers of `scan` and `compare_scans`, and of `scan_status` for a scan of this session, name the
folder that was read. Inputs are validated (node and function ids, claim atoms, at most 32 atoms per call),
and every output is engine-rendered text, with control characters escaped and detected secrets masked,
capped at 24,000 characters. `top_candidates` and `report` quote source lines with their string literals.
The other tools except `get_slice` can name files, functions, routes, calls and checks as the scan resolved
them, and such a name can hold a literal key or a regular expression as written. `guards` and `coverage` do,
for example. `get_slice` obeys the rule of [what is sent](#bring-your-own-key-byok) to a model.

## Hand-over to a coding agent

```
hunterkai handover                      # write hunterkai-fixes.md, after asking
hunterkai handover --to claude-code     # also start Claude Code with it (or codex, cursor), after asking again
hunterkai handover --check              # scan again: what is no longer found, and what is left?
```

- **The file** is a task for a coding agent that a person can read too. For each finding the agent is to
  read the code first and decide whether the problem is real, make the smallest change that removes the
  cause, or change nothing and say why. Every finding comes with its evidence (each step of the path with
  its place and its line of code), the checks HunterKai saw and cannot judge, the fix note, and how to
  see that it is done. The file ends with how to check the result and what the scan did not cover. It
  quotes lines of your code; secrets HunterKai recognised are masked. **Do not commit it:** it lists
  weaknesses of your code.
- **Which scan:** the last one of the directory when this version of HunterKai made it and no file
  changed since, otherwise a new one. HunterKai says which it is, and why.
- **Which findings:** the open ones a report lists by default and those your agent judged
  ("agent-observed"), the most severe first, at most 30 and about 80,000 characters. Dismissed and
  baselined findings and test code stay out. HunterKai says how many are left: run the command again when
  the first ones are done. It chooses from the first 5,000 findings of a scan, and says so when there are
  more. `--severity high` takes that severity and the ones above it. `--ids HK-0001,HK-0004` takes exactly
  these findings, of any tier, and nothing else. A false alarm comes back in the next file until a person dismisses it with
  `hunterkai dismiss` and trusts the directory (`hunterkai trust .`), because HunterKai ignores dismissals
  in a directory that is not trusted.
- **Less sure:** the open findings of rules that are [held for review](#commands) come after the others, in
  a part of their own, each with its place, its code in short and the advice of its fix note. The part says
  first that most of them are likely to be false alarms, that nothing in it is to be changed without a real
  problem, and that "not a real problem" is a good answer. It has at most 30 findings and about 12,000
  characters, and beside other findings it is never longer than the rest of the text. HunterKai counts what
  does not fit, and names the command that lists it. When a scan has only such findings, HunterKai says
  that a report lists none of them, and why, before it asks whether to write the file.
- **Where it is written:** `hunterkai-fixes.md` in the scanned directory, or the place `--output` names.
  HunterKai replaces only a file that begins like its own, and writes through no link inside the scanned
  directory. Without a terminal it writes only with `--yes`. A project can bring such a file along, so
  HunterKai warns when it has no record of writing the one that stands there: do not give that one to an
  agent.
- **`--to`** gives the agent your terminal, in the scanned directory, with one fixed message: read the
  file and follow it. The agent asks you its own questions, as you have set it up: HunterKai passes no
  option that skips them and changes none of its settings. `--yes` does not answer the question whether to
  start it. HunterKai starts an agent only in a directory you marked as trusted (`hunterkai trust .`), not
  when you ran `hunterkai audit` there since, and not without a terminal. Otherwise it says why and writes
  nothing. It looks for the agent's program on your `PATH`, and never inside the scanned directory or in
  the current one.
- **HunterKai as the agent's tool:** Claude Code and Codex get HunterKai's MCP server for this session
  only, so the agent can scan again and call `compare_scans` itself. Cursor's program has the tools when
  you ran `hunterkai mcp install --host cursor` and `cursor-agent mcp enable hunterkai`. Without them the
  agent runs `hunterkai handover --check`, which the file names.
  [HunterKai with your coding agent](coding-agents.md#let-your-agent-fix-the-findings) says which agents
  we tried, and how.
- **`--check`** scans again and compares with the last file. So does the end of an agent that `--to`
  started, with the file it was started with. Each finding of the file is *no longer found*, *still
  found*, or HunterKai *cannot tell*, with the reason: for example because a file could not be analysed in
  full or does not exist any more, because the scan left work out at a limit, because another route policy
  was in force, or because a finding of the same kind is there now. New findings are listed as well. A
  finding from the part "Less sure" that is still found, or a new one of a rule held for review, stands in
  a line of its own, with only its id: the first ten are named, and the others counted. "No longer found"
  does not prove that a weakness is gone, so read the change. HunterKai does not notice code that was
  moved out of a file that is still there into a directory it does not look into, such as an
  ignored one.
- **The exit code** after a comparison is 0 when every finding of the file is no longer found, and 1
  otherwise. A finding from the part "Less sure" does not count when it is still found, or when its code was
  changed or moved and a finding of the same kind is there now: your agent may have left a false alarm as it
  is. It does count when HunterKai is surer of it now, or cannot tell for another reason, for example because
  something was not analysed. A finding that you chose with `--ids` counts like any other, whatever its rule
  is. The exit code is also 1 when the new scan could not analyse all of a changed or new file of code, for
  example because its parser could not read some of it: HunterKai names the file, because findings can be
  missing there. New findings do not change the exit code. Without a comparison it is 0, or 3 when a
  part of the scan failed.
- **Fixed with a check:** many weaknesses are fixed with a check, such as an allowlist or a test that a
  path stays inside a folder. HunterKai cannot work out whether a check is good enough, so it goes on
  reporting such a finding. When it sees a check that was not there before, it says that it cannot tell.
  It does not notice a second check of a kind that was there before: the finding is then *still found*,
  with a note that there is a check. Read the check. When it is good enough, mark the finding with
  `hunterkai dismiss`.
- **What HunterKai remembers:** in `<state>/handover/`, the ids, titles and places of the scan's findings,
  digests of their statements and checks, of the file it wrote, and of the names of the files the scan
  could not analyse in full, and no code.

## Dismissals and baselines

A dismissal says a finding is not a vulnerability, with a reason; a baseline accepts the findings
a repository has today, so CI can fail on new findings only. Both live in the repository
(`.hunterkai/dismissals/<occurrence id>.json`, `.hunterkai/baseline.json`) so a team shares them
through version control, and only the engine writes them.

```
hunterkai dismiss HK-0002 --reason "the name is checked against an allowlist upstream"
hunterkai dismiss --list          # every dismissal against the latest scan; lapsed ones marked
hunterkai dismiss --remove HK-0002
hunterkai baseline                # scan, show what would be accepted, ask, write
hunterkai baseline --show
```

- **A person confirms each one.** The exact rule, in order:
  1. A command an agent host runs is refused, on a terminal or not and with `--yes` or not. The
     environment shows it: Claude Code sets `CLAUDECODE` in the shell it runs commands in, and
     Codex sets `CODEX_SANDBOX` or `CODEX_SANDBOX_NETWORK_DISABLED` in its sandbox. Cursor sets
     `CURSOR_AGENT`. The interactive app refuses in the same case. Other hosts are not recognised.
     The same rule covers `hunterkai trust`, changes to `byok.base_url`, `engine.path`,
     `engine.sha256` and `updates.check`, and the app's setup when it would trust a folder or change
     `byok.base_url`; that setup run then saves nothing. Listing or withdrawing trust stays available.
  2. On a terminal (standard input and standard error both terminals) HunterKai shows the
     finding (or how many findings) and what it will write, and asks; only `y` or `yes` goes
     on, and `--yes` does not skip the question.
  3. Without a terminal it refuses, unless `--yes` is given **and** the `CI` environment
     variable is set (to anything but empty, `0` or `false`): your own CI job passing `--yes`
     on purpose.

  The record says which (`terminal` or `ci-yes`). The MCP server has no dismiss or baseline
  tool. Rule 1 catches an agent host's own shell; it is not a wall against a program that changes its
  environment. What keeps a dismissal accountable is what the engine records (who, when and how it was confirmed, in the file you review and
  commit, and in the disposition log). Removing a dismissal only reopens a finding and needs no
  confirmation; listing changes nothing.
- **What is written.** A dismissal holds the occurrence id, the finding's cone signature (a
  hash of the code that the finding is about), the guards and sanitizers you saw, the reason, who
  (`--by`, default your user name) and when, the engine version and the confirmation. A baseline holds occurrence ids, rule ids and cone
  signatures: no code, no path, no secret. Each dismissal and removal is also appended to a
  hash-chained log in your state directory, outside the repository.
- **When they apply.** Only in a repository you marked trusted (`hunterkai trust`); `hunterkai
  audit` ignores them and lists each one in the coverage ledger, as it does `hunterkai: ignore`
  comments.
- **When they lapse.** A record holds while the code its finding is about stays the same. It lapses
  when a statement that the data passes through changes, when a check on the way or in front of the
  route is added or removed, when the route asks something else of a check, such as another role, when
  the method or the path of the route changes or its handler gets one more route, when the data can
  come from one more place, and when a finding that was only Plausible, or only in test code, is more
  than that now. Comments, white space, line breaks and other code of the same file lapse nothing;
  other quotes around a string count as a change. A renamed file on the way lapses nothing either,
  unless the data comes from several places: then the evidence can start at another one.
  When a record lapses, the finding is open again, the scan says how many records lapsed, and
  `--list` and `--show` mark them `LAPSED`. When a stage of that scan failed, both lists say so first:
  a finding that is missing from it can still be in the code.
- **What a record cannot see.** A record outlives some changes that matter. The most common one is a
  check in front of a handler that only calls the function holding the whole path, such as
  `(req, res) => ping(req, res)`: when that check is removed, the record stays. So it does when the
  same place reaches the same statement in one more way, when the body of a check changes, and when a
  value changes that the statement only names. [What a record
  outlives](engine-design.md#what-a-record-outlives) lists every case. Review the dismissals of a
  route when you change who may call it; a [route policy](#route-inventory-and-route-policy) reports a
  route that lost its check.
- **When an id changes.** Finding ids stay the same when code around the finding moves, when a route
  is added above it, or when a unit test is added. A finding gets a new id when its file, its
  enclosing function's name or the text of the reported statement changes, and, in a handler without a
  name of its own, when the path of its route does. A dismissal or a baseline of the former id does not
  cover it.
- **CI on new findings only:** commit a baseline; in a job that checks out your own repository
  (never a fork's pull request), run `hunterkai trust .` and then `hunterkai scan --fail-on
  validated,validated-policy,misuse-present,candidate`. Baselined findings are not open, so only new ones fail the job.

## Verify bundles

Every scan keeps a verify bundle in its run state: the commit and a hash of every scanned file,
the engine version and pipeline key (a hash of its rules and library models), every finding, and every
judge's claim atoms with the engine's results. `hunterkai scan --bundle <file>` also writes it to a file.

```
hunterkai scan . --bundle scan.bundle.json
hunterkai verify scan.bundle.json --path <clean checkout>
hunterkai verify <scan id>
```

`verify` scans the checkout again with the bundle's configuration, compares the files, every
finding and every claim (whose atoms the engine checks again and whose tier it derives again: a
stored verdict is never trusted), lists each difference and exits with 1 when there is any. When a
stage of that scan failed and there is no difference, it exits with 3, because not everything was
compared. A pass means the results follow from the code; it does not mean the code is secure. A scan that
read the repository's route policy kept outside the tree (`hunterkai policy init --outside`)
records that it did and the policy's content hash, never its path; `verify` reads that policy
again from your configuration, so verify such a bundle where the policy is, and another policy
is listed as a difference. A bundle never decides trust: a trusted scan's bundle
re-derives trusted (honouring the checkout's dismissals, baseline and ignore markers) only when
you ran `hunterkai trust` on the checkout; otherwise `verify` re-derives it untrusted and lists
that as a difference. The bundle format is in [rpc.md](rpc.md).

## Test code

Findings in test, fixture or example code (a directory such as `tests`, `test`, `__tests__`,
`spec`, `fixtures` or `examples`; a file such as `test_*.py`, `*_test.py`, `conftest.py`,
`*.test.*` or `*.spec.*`) are analysed and recorded with `scope: "test"`, but the default report,
`/findings`, the agent tools and `--fail-on` leave them out, and the scan says how many it left
out. `--include-tests` lists them. The rule reads paths and imports only: no file in the
repository can change it (neither `.hunterkai/` nor a test runner's configuration), and a test
path that production code imports, or loads by a name it fixes at least in part, stays production
code. Code that runs without an import counts as test code all the same: a route that a framework
serves from such a folder, for example `app/api/test/route.ts` in Next.js, and a server that
`package.json` starts from `examples/`. The route inventory leaves such routes out.

Most local rules, such as those for passwords in the code, for debug mode and for certificate checks, do
not run at all on test code, on mock, sample and demo data, on the configuration of build tools and on
settings that only a test run reads (`.env.test`, `.env.ci`, `tox.ini`), unless production code imports
the file. What they would find there is neither listed nor counted. The rules for keys of a known format,
such as the access keys of cloud providers, and those for GitHub Actions run on every file that a scan
opens.

A module beside the code whose file name or classes say that it makes data or helps for tests
(`orderFixtures.js`, `orderTestHelpers.js`, a class on a base of factory_boy) is left out of most local
rules too, when tests use it and no other code does. A module of helpers or one known by its class is
kept in all the same when something starts it or names it: a script, a service, a document or a text in
the code. A data flow that ends in a module of helpers that is left out counts as test code. The coverage
ledger counts the modules left out (`test-scope:modules-of-tests`) and what the rules would have found in
them (`test-scope:modules-of-tests:findings`).

TypeScript files that the project's build leaves out are analysed as production code. The
coverage ledger counts them, and the files and findings in test scope (`test-scope` layer rows), and
marks the count `capped` when the imports could not all be known.

## Route inventory and route policy

Every scan lists the routes of the project (Django and Django REST framework, Flask with
Flask-Login, FastAPI, Express with Passport, Next.js route handlers, API routes and Server Actions):
each route's method and path, its handler, the authentication, role and ownership checks found on
its way to the handler, and the objects the handler reads by a key the request supplies. A text
report says in one line how many routes there are, and lists them with `--routes`. Routes of NestJS, and
of a server made with the `http` modules of Node.js, are not listed, although their requests are
followed, and `complete` in the JSON report does not say so. A Markdown report ends with this inventory;
the JSON report carries it under `route_inventory` and the SARIF report as the run property `hk.routes`
(never as results), whole or, for a large inventory, as a bounded summary that points at the run's
`inventory.json`. The app's `/routes` and the MCP `routes` tool page through it. Checks are found from
the spec packs and the code's shape, without control flow: a listed check is not proved to run first.

Without a policy, routes that deviate from their siblings (one that lacks a check most of its
siblings carry, one that reads an object by a request key with no ownership check) are listed as
**Assist pointers**: review pointers ranked by how far the route deviates, with the counts behind
the rank, never findings and never a percentage.

A **route policy** says which routes need authentication or a role and which models need an
ownership check ([engine-design.md](engine-design.md), section 11, has the format):

```
hunterkai policy init        # scan, then write a draft from the inventory: suggestions only
$EDITOR .hunterkai/policy.yaml   # review every rule, then delete the `draft: true` line
hunterkai policy accept      # at a terminal: shows the policy, asks, writes the acceptance record
hunterkai policy             # where the policy is, its rules, and whether it is in force
```

- **Where it lives.** In a repository you trust (`hunterkai trust`), `.hunterkai/policy.yaml`, with
  its acceptance record `.hunterkai/policy-acceptance.json` beside it: commit both, and trusted
  scans read them. For any other repository, or with `--outside`, the policy is kept in your
  configuration directory, outside the repository;
  `hunterkai scan`, `hunterkai audit`, the interactive app's `/scan` and `/audit`, and the MCP
  `scan` tool read it, untrusted scans included, because the repository cannot write it. While one is
  kept outside, the in-tree policy is not read.
- **Acceptance is a person's step.** `hunterkai policy accept` and the app's `/policy accept` run
  only in a terminal (never in CI, in a pipe or over MCP) and never when an agent host's marker is
  set, show the policy as the engine reads it, and on yes record who accepted it, when, and the
  hash of its bytes. A draft, an unaccepted policy, or a policy changed after it was accepted
  counts for nothing until it is accepted again.
- **Violations** of an accepted policy are findings held at **Plausible**, because their precision
  has not been measured: missing authentication (`broken-auth`), a missing role check (`bfla`) and
  a missing ownership check (`bola`). Shown with `--show plausible`; their notes name the policy rule, the
  route and the checks found. To fail a job on a violation of your policy, add `plausible` to
  `--fail-on`. It then fails on every other Plausible finding too.

## Newer and withdrawn versions

HunterKai asks npm whether there is a newer version, and whether its publisher has withdrawn the
version you have (npm calls it deprecated), for example because it misses findings it should report.
You read the answer after a report, on standard error, or in the first lines of the app:

```
HunterKai X.Y.Z is available, you have 0.1.0. Update: npm install -g hunterkai@X.Y.Z
Release notes: https://github.com/Bountykai-Security/hunterkai/releases
```

You decide about an update: HunterKai never downloads or installs anything by itself. Type the
command in your home folder, not inside a repository you do not trust: `cmd.exe` on Windows would
start a program called `npm` from that repository first. On Windows, a line below the command says so.

- **What is sent.** One HTTPS request for `https://registry.npmjs.org/hunterkai`, the public
  description of the package. It says nothing about you, your computer or your code, not even which
  version you have: HunterKai looks for that one in the answer. npm sees the IP address the request
  comes from, as it does when you install a package.
- **When.** Only when a person can read the answer: in the app, and beside `scan` and `audit` when
  standard output and standard error are both a terminal. `explain` is over too soon to ask, so it only
  shows the last answer. Never when `CI` is set, in a pipe, over MCP, or when an agent host runs the
  command. The first run only says that HunterKai will ask. Later runs ask at most once in 24 hours,
  also when nobody answered.
- **A scan stays the same.** A separate program asks, beside the scan, which does not wait for it.
  When the scan ends first, the question is dropped. A later run asks again: after an hour, or after
  24 hours when the question was already sent. A question that fails shows nothing.
- **To switch it off,** run `hunterkai config set updates.check false`, or set the environment
  variable `HUNTERKAI_NO_UPDATE_CHECK` or `NO_UPDATE_NOTIFIER` to any value. Nothing in a scanned
  folder can switch it on or off or change the address, and a command an agent host runs cannot
  change the setting.
- **Limits.** HunterKai asks npm's public registry directly: it uses no proxy, no mirror, no `.npmrc`
  and no certificate that your company added. Where npm cannot be reached in this way, you hear
  nothing. You also hear nothing when you use HunterKai only in CI or through a coding agent. A scan
  that takes only a second or so may end before npm answers: if all your scans are that short, you may
  never hear of a newer or a withdrawn version. In all these cases, look at the
  [releases](https://github.com/Bountykai-Security/hunterkai/releases) from time to time.

The last answer and the time of the next question are in the file `update-check.json` in the state
directory.

## Configuration

HunterKai keeps two directories, both outside every scanned tree. `hunterkai config path` prints where
they are on your computer: the configuration file, `config.json`, which is in the settings directory,
and the state directory.

| System | Settings | State |
|---|---|---|
| Linux and macOS | `~/.config/hunterkai`, or `$XDG_CONFIG_HOME/hunterkai` | `~/.local/state/hunterkai`, or `$XDG_STATE_HOME/hunterkai` |
| Windows | `%LOCALAPPDATA%\hunterkai\config` | `%LOCALAPPDATA%\hunterkai\state` |

`HUNTERKAI_CONFIG_DIR` and `HUNTERKAI_STATE_DIR` name others. Keys are read from standard
input (`hunterkai config set keys.anthropic -`), never from the command line, and shown masked. On
Windows the configuration file, which can hold your API key, has the permissions of its folder (by
default your application data folder); HunterKai sets none of its own. Elsewhere it is readable by
you only.

### The state directory

It holds a record of **every folder you have ever scanned**: the last 20 scans of each, with their
findings, reports, file names and short excerpts of code. Each folder has a directory of its own there,
named by a code that is made from the folder's path. HunterKai never removes one by itself, also when
the project is gone.

You may delete the state directory when nothing of HunterKai runs: no scan, no app, no agent session
that uses it. The next scan makes a new one. For every project, this is lost:

- the stored scans. `explain`, `dismiss` and `verify <scan id>` need a new scan first;
- the log of who dismissed what, and when. The dismissals and baselines themselves are files in your
  repositories and stay;
- what `hunterkai handover --check` compares with;
- the answers of a model that a scan with your own key could not use;
- when HunterKai last asked npm for a newer version. It says again that it will ask, before it does.

Your settings, keys, trusted folders and the route policies kept outside a repository are in the
settings directory. They stay.

The state directory has a small `state-version` file. A state directory written by a newer
HunterKai is refused with a message that says so (upgrade HunterKai, or point
`HUNTERKAI_STATE_DIR` at another directory); one without the file is version 1.

If HunterKai cannot open its state directory, the directory may belong to another user, for example
after a run with `sudo`. Change its owner, or set `HUNTERKAI_STATE_DIR` to another directory.

For development, point the CLI at an engine you built:

```
hunterkai config set engine.path /path/to/target/release/hunterkai-engine
```

This pins the file's SHA-256; run it again after each rebuild.

## Development

From the repository root:

```
npm ci
npm run build       # packages/hunterkai/dist and fix-notes (copied from rules/fix-notes)
npm test            # compiles to test-build and runs node:test, with a mock engine
```

The fix notes live in `rules/fix-notes/` at the repository root, where the engine's rules point at
them. The build copies them into the package's `fix-notes/`, which the package ships, so `hunterkai check`
and a hand-over can quote them after `npm i -g hunterkai`. A source checkout that was not built reads them
from `rules/fix-notes/` directly.

Node.js 22 or newer. The package has no install scripts, and the repository's `.npmrc` keeps
dependencies' install scripts from running.

## Licence

GNU Affero General Public License, version 3 only: see [LICENSE](../LICENSE) and the
[README](../README.md#licence).
