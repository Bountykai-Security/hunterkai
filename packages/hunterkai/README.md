# HunterKai

**A security scanner for Python and JavaScript/TypeScript code that shows you the path from the request to
the dangerous line.**

HunterKai is an open-source static analysis (SAST) tool for the command line and for your AI coding agent.
It follows data from a web request through your functions and files to the call where it can do harm (taint
analysis). It looks for vulnerabilities such as SQL injection, OS command injection and insecure
deserialization, for secrets such as API keys in the code, and for [more](#what-it-looks-for).

```sh
npm install -g hunterkai     # needs Node.js 22 or newer
hunterkai scan .             # in your project
```

- **You see the evidence.** `hunterkai explain HK-0001` shows the path of a data-flow finding step by step,
  with file and line, and how to fix it. And every finished scan records what it could not analyse, as far
  as it can tell.
- **It runs on your machine.** HunterKai never runs the code it scans and sends no telemetry. A scan needs no
  account and no network, and uses no AI unless you add your own key. Once a day, when you use it in a
  terminal, it asks npm whether there is a newer version: [you can switch that off](#privacy-and-security).
- **It works with your coding agent.** `hunterkai init` writes a rule that asks Claude Code, Codex or Cursor
  to check their changes before they push, and a built-in MCP server gives them the evidence of each finding:
  [what we tried, and what not yet](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/coding-agents.md#check-before-each-push).
- **It knows common web frameworks.** It follows requests in Flask, Django, FastAPI, Express, NestJS and
  Next.js, [with gaps that we list](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/supported-frameworks.md#where-untrusted-data-enters).

> **This is a preview (0.1): expect many false alarms.** Precision on real code is **unmeasured**, and
> every scan report that lists a finding says so. In open-source applications that HunterKai had never
> seen, AI assistants called most of the listed findings false alarms. No person has checked their labels.
> A finding is a place to look, not a proven vulnerability, and an empty report does not mean the code is
> secure. Commands and output formats may still change. [The limits that matter most](#limits).
>
> **Let your coding agent check the findings first:** `hunterkai handover` writes them as a task for it.

![The HunterKai app after a scan: six findings in a project called flower-shop, each with its file and line. Five come first, the most severe on top (three critical, one high, one medium), and one of medium severity stands apart as less sure. Below them are the keys to read a finding, give them to a coding agent or save them.](https://raw.githubusercontent.com/Bountykai-Security/hunterkai/main/docs/images/app-findings.png)

The app after a scan of a small made-up project. `hunterkai scan .` prints a report like this one:

```console
$ hunterkai scan .
Candidates, not yet judged (2)
  HK-0001  [critical] SQL injection: request data reaches a query
           app.py:14  in app.users, data enters at app.py:12
           │ db.execute(f"SELECT id, email FROM users WHERE name = '{name}'")
           fix: Use bind parameters for SQL
  HK-0002  [critical] OS command injection: request data reaches a command
           app.py:23  in app.run_ping, data enters at app.py:20
           │ subprocess.check_output(f"ping -c 1 {host}", shell=True)
           fix: Run commands without a shell

Coverage: analysed 2 of 2 files; 0 skipped.
Precision: unmeasured, so expect false alarms. Let your coding agent check each finding first: `hunterkai handover`

Routes: 2 found, 2 without a recognised check. --routes lists them.
```

(Shortened: the full report also has a header, two lines on what a candidate is, and the command that
explains the first finding.)

HunterKai is free software under the [GNU AGPL, version 3](#licence). It runs on
[Linux, macOS and Windows](#install), and needs no account and no key.

## Let your coding agent check its own code

```sh
npm install -g hunterkai
hunterkai init           # in your project: shows a rule for your agent, and writes it after you say yes
hunterkai check          # what your agent then runs before it pushes; you can run it too
hunterkai handover       # for the code you have already: writes its findings as a task for your agent
```

The rule asks Claude Code, Codex, Cursor (now Grok Build) and other agents that read `AGENTS.md` to check
their changes once before they push. Your agent then reads the code of each finding, fixes what is real,
changes nothing for a false alarm and tells you what is left. An agent can overlook a rule, and no new
findings does not mean that the code is secure: [what is written, and what we
tried](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/coding-agents.md#check-before-each-push).

**For a first scan we recommend `hunterkai handover`.** A report still lists many false alarms. The task asks
your agent to read the code of each finding before it decides, and to change nothing without a real problem.
[It can also start your agent](#with-your-coding-agent).

## Install

You need Node.js 22 or newer. With an older one, npm only warns and leaves the engine out, and
HunterKai says so when you scan. Git is optional for a scan. `hunterkai check` and diff scans need it
(version 2.32 or newer).

```sh
npm install -g hunterkai
hunterkai version        # shows the engine it found and that its SHA-256 matches
```

The npm package brings a prebuilt engine for Linux (x64, arm64; glibc 2.35 or newer), macOS (arm64,
x64) and Windows (x64). On any other platform, [build it from source](#build-from-source).
HunterKai's packages have no install script. npm, pnpm and Bun install exactly the versions of all
other packages that this version of HunterKai was tested with; Yarn chooses the versions of the
indirect ones itself. [Supported platforms, and notes for Windows](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/platforms-and-windows.md) says
more, also for when PowerShell refuses to run scripts.

pnpm 11 and Yarn 4.15, and newer ones, take a version only when it is a day old, unless you changed that. On
the first day of HunterKai 0.1.0, pnpm then installs an empty placeholder without a `hunterkai` command, and
Yarn can refuse it. Use npm on that day, or name the version: `pnpm add -g hunterkai@0.1.0`.

**To uninstall,** run `hunterkai config path`, which prints your configuration file and the directory with
the results of your scans. If you gave a coding agent HunterKai's rule or registered it there, [take that
out first](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/coding-agents.md#remove-everything), while the command still works. Then run
`npm uninstall -g hunterkai`, and delete that directory and the folder that holds the configuration file:
your trusted folders and route policies are in it too. In your projects, `hunterkai-fixes.md` and the folder
`.hunterkai/` stay until you delete them.

HunterKai is published in two places only: on npm, as `hunterkai` and `@hunterkai/engine-…`, and on
the [releases page](https://github.com/Bountykai-Security/hunterkai/releases) of this repository. A package
of this name anywhere else is not ours.

Two warnings, because of how npm starts programs:

- **On Windows, do not run HunterKai in `cmd.exe` from inside a repository you do not trust.**
  `cmd.exe` starts a `node.cmd` or `node.exe` of the current folder before the installed one, so
  the repository's own program would run. Run `hunterkai audit <path>` from another folder, or use
  PowerShell. There, type `hunterkai` and not `hunterkai.cmd`, which `cmd.exe` runs.
- **Do not run `npx hunterkai` inside a repository you do not trust.** `npx` can pick up that
  repository's own package of the same name.

**The SHA-256 check finds a damaged engine. It does not prove who built it**, because the expected
value comes with the engine. These two commands do, for a file that you download now: the second one
fails unless our release workflow built the file from the tag of that version. They do not look at a
HunterKai that is installed already. Do the same for the package `hunterkai`, which starts the engine.

```sh
npm pack @hunterkai/engine-linux-x64@0.1.0
gh attestation verify hunterkai-engine-linux-x64-0.1.0.tgz --repo Bountykai-Security/hunterkai --signer-workflow Bountykai-Security/hunterkai/.github/workflows/release.yml --source-ref refs/tags/v0.1.0
```

[Check who built a package](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/platforms-and-windows.md#check-who-built-a-package) says what they
need, and names the other packages.

## Quick start

```sh
hunterkai scan .                     # scan this directory
hunterkai explain HK-0001            # what is wrong, the path of the data step by step, how to fix it
hunterkai explain HK-0001 --full     # can add code examples and, for some findings, when they do not apply
hunterkai audit ./their-repo         # code you did not write: its own HunterKai settings are ignored
hunterkai explain HK-0001 --path ./their-repo    # a finding of a folder you are not in
hunterkai scan . --show all          # every finding outside test code, the weaker tiers included
hunterkai scan . --format json --output report.json    # everything, with the coverage ledger
hunterkai                            # the interactive app
```

On Windows, run `audit` from outside the repository or in PowerShell (see the warning above).

A report lists a few findings of each rule and says how many more there are; `--show` lists them all.

`scan` exits with 0 when it finishes, whatever it finds, and with 3 when a part of the analysis
failed. To make findings fail the command (exit 1), add
`--fail-on validated,validated-policy,misuse-present,candidate`. (`validated-policy` is kept for route
policies: no finding gets it in this version.) The list is exact: a tier you leave out never fails the
command, however strong it is. A scan with `--diff` needs no such option: a new finding of these four
tiers fails it. `hunterkai --help` lists every command, and the [command reference](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/reference.md)
describes them.

**The interactive app.** Run `hunterkai` in your project. The first time, it asks one question,
whether to scan this folder now, and Enter scans it. Then it opens the results, the most severe first.
Press Enter to read one: what is wrong, the path of the data with its lines of code, what may make it
harmless, and how to fix it. Press `a` to give the findings to your coding agent (Claude Code, Codex
or Cursor): the app shows what it would write and start, and asks before it does either. When the
agent has ended, it scans again and says what is no longer found and what is left. "No longer found"
does not prove that a weakness is gone. The [reference](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/reference.md#interactive-app) lists all
keys and commands.

## What it looks for

"Looks for" is not "finds every one". The last column names the [tier](#what-the-tiers-mean): the
default report lists a candidate and a misuse, and only counts a Plausible finding.

| Class | Python | JavaScript / TypeScript | Reported as |
|---|:---:|:---:|---|
| SQL injection | yes | yes | candidate; held through functions |
| NoSQL injection | yes | yes | candidate |
| OS command injection | yes | yes | candidate; in Python held through functions |
| Code injection | yes | yes | candidate; in Python held through functions |
| Server-side template injection | yes | yes | candidate |
| Path traversal | yes | yes | in Python Plausible (held); in JavaScript/TypeScript candidate, held through functions |
| Server-side request forgery | yes | yes | candidate; in Python Plausible (held) |
| XML external entities | yes | yes | candidate, misuse |
| Insecure deserialization | yes | yes | candidate |
| Open redirect | yes | yes | Plausible (held) |
| Mass assignment | yes | yes | Plausible (held) |
| Unsafe file upload | yes | yes | candidate, when the code itself shows that the file keeps the client's name in a folder the application serves |
| Prototype pollution | – | yes | candidate |
| Regular-expression denial of service | yes | only a slow pattern in the code itself | in Python misuse and candidate, the candidate held through functions; in JavaScript/TypeScript Plausible (held) |
| Cross-site scripting (reflected, stored) | yes | yes | Plausible only |
| Cross-site scripting (DOM) | – | yes | Plausible only |
| Hard-coded secrets, and secrets that fall back to a text in the code | yes | yes | misuse for keys of a known format, keys that sign tokens and, in Python, a text that a secret falls back to; Plausible (held) when only its name gives a secret away, for private keys and, in JavaScript/TypeScript, for such a text |
| Weak cryptography, TLS checks off | yes | yes | misuse; Plausible (held): MD5 and SHA-1, predictable random values, TLS checks that JavaScript/TypeScript code switches off, and in Python those of an `ssl` context |
| JWT verification off or bypassed | yes | yes | misuse; Plausible (held) in Python when a call switches the check off, and for `decodeJwt()` of jose |
| Debug mode, CORS and cookie misconfiguration | yes | yes | misuse; a cookie that holds only a flag Plausible; Plausible (held): debug mode that Python code switches on in Django or Flask, and CORS in JavaScript/TypeScript, except with Socket.IO |
| Cross-site request forgery | yes | yes | misuse; in Python Plausible (held); Assist |
| Missing authentication, role or ownership checks | yes | yes | Plausible, and only against a [route policy](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/reference.md#route-inventory-and-route-policy) you accept |
| GitHub Actions script injection and untrusted checkout | workflow files | workflow files | Plausible (held) |

**Held** means that a rule still raised more false alarms than real findings in our own trials, as AI
assistants judged them, so its findings are Plausible: the report only counts them and names the rule,
and `hunterkai scan . --show plausible` lists them. **Held through functions** means that this holds for a
part of the findings: one is listed when the request data gets to the dangerous call without being handed
to another function of your project, and the others are held. In this version these rules are held:

| Held | Rules |
|---|---|
| All findings | data flows: `py.path-traversal`, `py.ssrf`, `py.open-redirect`, `js.open-redirect`, `py.mass-assignment`, `js.mass-assignment` |
| | secrets: `py.hardcoded-secret`, `js.hardcoded-secret`, `config.hardcoded-secret`, `secret.private-key`, `js.published-fallback-secret` |
| | other local rules: `py.weak-hash`, `js.weak-hash`, `py.insecure-random`, `js.insecure-random`, `py.tls-unverified-context`, `js.tls-verify-disabled`, `py.jwt-verify-disabled`, `js.jose-decode-without-verify`, `py.csrf-disabled`, `js.cors-credentials-any-origin`, `js.regex-redos`, `py.django-debug`, `py.flask-debug`, `gha.script-injection`, `gha.untrusted-checkout` |
| Through functions | `py.sql-injection`, `js.sql-injection`, `py.command-injection`, `py.code-injection`, `py.redos`, `js.path-traversal` |

JSON keeps the held findings, `hunterkai explain` explains them, and they do not fail a CI run that asks
for candidates. Some of them are real. Your coding agent [gets them
too](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/coding-agents.md#check-before-each-push), after the others and marked as less sure. A rule that is
not held can raise many false alarms too.

**Cross-site scripting is never in the default list.** The report counts it as Plausible, and
`--show plausible` lists it.

**Uploads in Flask:** HunterKai does not recognise a relative path, such as `static/uploads`, or one
made from `app.root_path` as the folder that Flask serves, so an upload that is saved there gives no
file upload finding. It recognises `app.static_folder` and a path made from `__file__`.

**Not checked:** vulnerable dependencies, sensitive data exposure, race conditions, resource
exhaustion, business logic, and the type and size of an uploaded file. A Flask or FastAPI view that
returns HTML as a plain string gives no cross-site scripting finding.

**Request data is followed only for these frameworks:**

- Python: Flask, Django and Django REST framework, FastAPI and Starlette, `http.server`, and WSGI
  applications started with `wsgiref`;
- JavaScript/TypeScript: Express, NestJS, Next.js (but not Server Actions, the `query` and `params` of
  `getServerSideProps`, the path segments of a route handler, what `headers()` and `cookies()` return, nor
  most data of route handlers without type annotations) and the `http`, `https` and `http2` servers of
  Node.js (the address and the headers of a request, but not its body).

An application built on another framework can look clean because HunterKai does not see where its
requests arrive. When it finds another web framework it knows by name, such as Koa, Fastify, Hono or
Pyramid, every report says that its requests are not followed. In the browser, the page's address and
the messages it receives are followed as well. [Supported frameworks and
libraries](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/supported-frameworks.md) has the details, and says which data gives only Plausible
findings, which the default report counts but does not list.

**Command-line arguments, standard input and environment variables are not treated as untrusted in
this version.** A command-line tool that passes an argument to a shell gets no data-flow finding for
it.

HunterKai also knows many SQL, MongoDB and HTTP client libraries (but not Drizzle or `node:sqlite`, for
example), template engines and the most used functions of both standard libraries. When untrusted data
reaches a library call it does not know, the coverage ledger in the JSON report lists that call. In Vue
and Svelte components it reads the scripts and the raw-HTML bindings.

## How it works

1. The engine, written in Rust, parses your files and builds a graph of how values move through them.
2. It follows untrusted data through that graph to dangerous calls, across functions and files.
3. Local rules find misuse that needs no data flow, such as a disabled TLS check.
4. Each finding gets a tier that says how strong its evidence is, and why it is not stronger.
5. The coverage ledger records each file as analysed, partly analysed, skipped or failed, with the
   reason, and the library calls it has no model for.

Two scans of the same code on the same machine, with the same settings and version, should give the
same findings. `hunterkai verify <scan id>`, run in the scanned folder, scans it again and lists any
difference. The first line of a report has the scan id.

As one example, this version scanned about 100,000 lines of JavaScript in about 1.3 seconds with about
200 MB of memory (the median of three scans on 31 December 2026, on a Linux machine with 8 processors that
did nothing else); another project of this size can take longer and need more.

Only data-flow findings have a path that `hunterkai explain` shows step by step. A misuse finding names
the place, the code and the reason.

## What the tiers mean

| Tier | Meaning | Listed by default |
|---|---|:---:|
| **Misuse present** | A dangerous pattern is in the code. It does not say the pattern is exploitable. | yes |
| **Candidate, not yet judged** | The engine found a complete path from a place where untrusted data enters to a dangerous call. Nobody has judged it: read it. | yes |
| **Validated** | A model you chose made claims about the path, and the engine checked them against its graph. They agree with the evidence. It does not prove that the finding is real. | yes |
| **Agent-observed** | The same, with claims from your own coding agent. | no |
| **Plausible** | Something makes the finding uncertain; the report names what. | no |
| **Unresolved** | Not given in this version. When a model objects to a finding, the objection is printed beside it, and the finding keeps its tier. | no |
| **Assist** | A place worth a look. Never a finding. | no |

Among the findings held at Plausible, each with its reason:

- a flow through a function that HunterKai has no model for. `decodeURIComponent()`,
  `Buffer.from(text, "base64")` and `Promise.all()` in JavaScript and `yaml.safe_load()` in Python are
  examples;
- request data that a function reads from a `req` or `request` it gets from other code: an Express
  handler inside a wrapper such as `asyncHandler(...)`, a controller method called from
  `(req, res) => files.list(req, res)`, or a helper such as `readDir(req)`;
- a finding of a held rule (see [What it looks for](#what-it-looks-for));
- a dangerous call on an object HunterKai could not identify, so that it went by the name of the method:
  for example a database connection kept on Flask's `g`, or one of a library without a model. Such a
  finding can be as real as a candidate;
- data that is stored first, for example in a database, and read later;
- a flow behind a check in your code that HunterKai sees but cannot work out. The finding names the
  check. A check with a hole can keep a real vulnerability out of the default list this way. A check
  that refuses the addresses inside your own network before a request is an exception: it holds nothing
  back, and the finding says where your code looks at the address, when HunterKai saw it. So in
  JavaScript/TypeScript the request stays in the default list; in Python the whole rule is held;
- a decoded token that seems to come straight from your identity provider, or whose origin HunterKai
  does not see.

[Why a finding is only Plausible](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/limits.md#why-a-finding-is-only-plausible) has the other reasons.
Among them are settings and passwords for development, options that only a setting switches on, words that
may be a password, keys that a web page has to hold, and login tokens.

So read these too: `hunterkai scan . --show plausible` lists them.

## In CI

```yaml
on: pull_request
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
      - run: npm install -g --ignore-scripts hunterkai@0.1.0
      - run: hunterkai audit . --diff "${{ github.event.pull_request.base.sha }}"
```

The whole tree is analysed, and only findings that touch the change are listed and can fail the job.
It needs no key and no secret. `audit` ignores the pull request's own HunterKai settings, so a
change cannot dismiss its own findings.

**This is not a complete gate for pull requests from forks.** Among the ways past it, the simplest
first:

- It changes the workflow file: GitHub runs the version in the pull request. Review every change under
  `.github/workflows` by hand.
- Its code is in a folder for tests or examples, such as `test`, `spec` or `examples`, also when a
  framework serves a route from there or `package.json` starts a server there. The report counts such
  findings and does not list them.
- It puts a check that HunterKai cannot work out in front of the dangerous call, for example a call of
  a library function, also when it lets everything pass. The finding is then Plausible: the report
  counts it and does not list it, and the job passes.
- Its code is in a file HunterKai does not read: one that looks binary or minified (also a bundler's
  packed chunk with a content hash in its name) or is larger than 2 MiB, one in a vendored folder such
  as `node_modules`, a symbolic link, or JavaScript in a file with another ending, which Node.js runs
  all the same. A minified script is only searched for keys of known formats.
- It does not write the dangerous call out: it puts the name of the function together, or decodes a
  string and runs it as code. The default report says nothing about it.

The report names the changed source files it did not analyse: review them by hand. A changed source
file that an ignore rule hides from the scan fails the job.

**A change that removes a protection can pass too**, for example one that empties a check in a helper
function: it touches nothing of the finding it opens. To catch more of these changes, compare with a
scan of the base too, with `--base-results`; the guide below shows the step.

For code scanning, write SARIF with `--format sarif --output hunterkai.sarif` and upload it in a
later step that has `if: always()`, because a finding makes the scan step fail. To adopt HunterKai
on an existing project, accept today's findings with `hunterkai baseline` and commit the file. The
[guide to continuous integration](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/continuous-integration.md) has each step.

## With your coding agent

```sh
hunterkai mcp install --host claude-code    # or: codex, cursor
```

This registers a local MCP server with Claude Code, Codex or Cursor (now Grok Build). Then ask your
agent to scan the project with HunterKai and check its findings. It works in your own session,
with your agent's model and on your account; HunterKai needs no key. The agent can scan, read
evidence and submit claims, which the engine checks. HunterKai's tools give it no way to create,
dismiss or delete a finding. An agent that can run commands or edit files can still change the
dismissal and baseline files in your repository, so review those changes. Add `--dry-run` to see
what would be registered.

To have findings fixed, run `hunterkai handover --to claude-code` (or `codex`, `cursor`): it writes them
to a file as a task for your agent, starts the agent after asking you, and shows afterwards what is no
longer found and what is left. Findings of [held rules](#what-it-looks-for), which a report only counts,
follow in a part of their own: your agent is to read the code and to change nothing without a real problem.
An agent can change files and run programs, so HunterKai starts one only in a folder you trust: run
`hunterkai trust .` in the project once before.

The agent also reads your code itself and sends what it reads to its own provider.

[HunterKai with your coding agent](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/coding-agents.md) says for each agent how to check the
connection, what to ask first and how to remove it.

HunterKai is an independent project. It is not affiliated with or endorsed by the makers of these
products.

## With your own key

Model judging is **experimental**, and off unless you ask for it.

```sh
hunterkai config set keys.anthropic -       # reads the key from standard input
hunterkai scan . --byok --budget 5          # at most 5 US dollars for this scan
```

Before each call, HunterKai reserves the most that call can cost at the prices in its price table,
and does not send a call that does not fit in the budget. When the price table is too old, it sends
nothing until you update HunterKai, give it current prices or pass `--allow-stale-prices`. The scan
sends the code around the path of each candidate to the provider you configured, and nothing to us.

The default model is Claude Opus 5.6, which needs 30-day data retention at Anthropic unless your
organisation qualifies for an exception; the [reference](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/reference.md#bring-your-own-key-byok) says how
to choose another. With it, a call is sent only while more than $0.35 of the budget is left. When the
provider refuses the key, has no credit left or asks for a long wait, the scan stops calling it and says
why.

The interactive app (`hunterkai`) works offline or with your coding agent. Chat with a model and
`/fix`, which proposes a change to the code, are not in this version.

## Privacy and security

What leaves your machine, by the way you use HunterKai:

| Use | What is sent | To whom |
|---|---|---|
| `scan`, `audit` and every other offline command | nothing, except the question in the next row, and except with `--diff` or `hunterkai check` in a repository you trusted whose `.git` names files on a network share (see [Limits](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/limits.md#diff-scans)) | |
| Once a day, in a terminal | the question whether there is a newer version of HunterKai, which says nothing about you or your code | npm's public registry |
| `scan --byok` | the engine's slice of each candidate: the code around the path, with recognised string literals replaced and detected secrets masked | the provider you configured |
| Chat and `/fix` in the interactive app | not in this version | |
| Your coding agent (MCP, or findings handed over in the app or with `hunterkai handover`) | the evidence HunterKai returns, source lines included, with detected secrets masked, **and any code the agent reads itself** | the agent's own provider |

Nothing is ever sent to us.

- **It never runs your code.** It does not install, build, import or test it. If Git is there, the
  engine uses it only to read the index and history, with hooks, filters and configured programs off.
- **No telemetry, no account, and a scan needs no network** unless you add `--byok`. The first two rows
  of the table name the two exceptions.
- **It tells you about newer versions, and about a version we had to withdraw.** For that it asks
  npm, at most once a day and only when you use it in a terminal, never in CI or over MCP. The
  question says nothing about you or your code, not even which version you have; npm sees your IP
  address, as it does when you install a package. HunterKai says so before it asks for the first
  time, and never downloads or installs anything by itself. Switch it off with
  `hunterkai config set updates.check false` ([details](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/reference.md#newer-and-withdrawn-versions)).
- **Your keys never reach the engine.** Only `HUNTERKAI_ANTHROPIC_API_KEY`,
  `HUNTERKAI_OPENAI_API_KEY` or HunterKai's own configuration are read, never your general API key
  variables.
- **It keeps its state outside your repository.** The last 20 scans of each repository stay on
  your disk, with short code excerpts. `hunterkai config path` shows where, and [the
  reference](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/reference.md#the-state-directory) says what is lost when you delete them.
- **It treats a scanned repository as hostile.** Parsing runs in separate processes, and on Linux and
  Windows each has a memory limit.

Please report a vulnerability in HunterKai privately: see [SECURITY.md](https://github.com/Bountykai-Security/hunterkai/blob/main/SECURITY.md).

## Limits

The eight that matter most. [All known limits](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/limits.md) has the details and the others.

- **Expect false alarms.** Precision on real code is unmeasured, and there is no measurement of what
  HunterKai misses. The type of a route parameter is not evaluated in Flask and Django. Request data in
  one field can count as being in all. So a number can be listed as an injection, and a finding may name a
  field that the program filled itself.
- **Most checks in your code are not evaluated.** HunterKai applies the sanitizers it knows. It
  does not yet evaluate most checks in your code, so a candidate may already be protected. When it
  sees a check on the way of a flow and cannot work out whether it is enough, the finding is only
  Plausible. A check for a role alone does not take a finding off the list. A finding can stay listed after
  a sound fix, also after one that our fix notes advise.
- **Requests are followed only for the frameworks named above.** Command-line tools are barely covered:
  arguments, standard input and environment variables are not treated as untrusted, and the report does
  not say so.
- **Data is not followed everywhere.** What a middleware stores on `req`, `res.locals` or Flask's `g` for
  a later function gives no finding there, and neither do the parameters of a FastAPI dependency
  (`Depends`). In JavaScript, data is not followed into a function that is called through `.bind()`,
  `.call()` or `.apply()`, nor into one that `util.promisify` wraps when it is your own or comes in as a
  parameter, as in `(fn) => util.promisify(fn)`. What `push()` adds to a list is not followed either. Such
  a flow usually gives no finding.
- **Some files are not read, or only in part, and a scan has work limits.** HunterKai skips untracked
  files that `.gitignore` covers, minified scripts, files larger than 2 MiB and vendored folders. A key in
  a `Dockerfile`, a shell script or a Markdown file is not found. The parser does not know every valid form
  of TypeScript and JSX. When a scan reaches a work limit, findings can be missing. The coverage ledger in
  the JSON report names the limit as `capped`. The text report says it only in some cases: it counts the
  files that a limit cut off, but when there are findings, it does not say that a limit stopped a stage of
  the scan.
- **Findings in test, fixture and example code are not listed**, and `--fail-on` does not count them,
  unless you add `--include-tests`. The report says how many there are. The name of the folder or file
  decides, unless code outside such folders and files imports it. So this includes a route that a framework
  serves from such a folder, for example `app/api/test/route.ts`, and a server that `package.json` starts
  from `examples/`. Most local rules, such as the one for passwords, do not run on such files at all, also
  with `--include-tests`.
- **Secrets are masked where HunterKai recognises them.** Others can still appear in a report, in the
  stored results and in what a model receives. A mask shows up to four first characters, the length and a
  short hash of the secret. That is enough to test guesses, so treat a weak password as disclosed when
  others can read a report that shows its mask. A password inside an address, such as
  `postgres://user:password@host/name`, is not reported.
- **A diff scan is only as reliable as the repository's history**, and it can miss a new way into an old
  finding. Scan a repository that reached you with its `.git` inside, such as an archive, without
  `--diff`.

## Questions

**Is a candidate a vulnerability?** It is a path worth reading. Run `hunterkai explain <id>` and
decide.

**What if a finding is wrong?** Dismiss it with `hunterkai dismiss <id> --reason "…"`. The dismissal
is a file in your repository that you can review. It lapses when the code it is about changes: a
statement the data passes through, the route or a check in front of it, or another place the data
comes from. Comments, white space, line breaks and the code around it change nothing; other quotes
around a string count as a change. It does not see every change: the check of a route that only calls
the function with the finding is one example, and [the
reference](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/reference.md#dismissals-and-baselines) names the others.
Scans apply it once you run `hunterkai trust` on the repository. A wrong finding is a bug: please
[open an issue](https://github.com/Bountykai-Security/hunterkai/issues) with a small example you wrote for
it, not your private code.

**Does an empty report mean my code is safe?** No. Look at what the coverage ledger, in the JSON
report, says was not analysed.

**Do I need AI?** No. Without a key or an agent, HunterKai uses none.

**Can I use it at work?** Yes, under the licence below.

## Build from source

You need Rust (rustup installs the version in `rust-toolchain.toml` for you), a C compiler and
Node.js 22 or newer.

```sh
cargo build --release -p hunterkai-engine
npm ci
npm run build
node packages/hunterkai/dist/cli.js config set engine.path "$PWD/target/release/hunterkai-engine"
node packages/hunterkai/dist/cli.js scan ../your-project
```

On Windows, add `.exe` to the engine's name. A scan of HunterKai's own repository lists false alarms: its
rule files quote the settings that the rules look for.

## Contributing and support

- Questions and ideas: [GitHub Discussions](https://github.com/Bountykai-Security/hunterkai/discussions).
- Bugs: [GitHub issues](https://github.com/Bountykai-Security/hunterkai/issues).
- To help, send a small made-up example of a wrong finding or a missed one: [choose a
  form](https://github.com/Bountykai-Security/hunterkai/issues/new/choose). We cannot merge outside code
  yet, because the contributor agreement is only a draft: [CONTRIBUTING.md](https://github.com/Bountykai-Security/hunterkai/blob/main/CONTRIBUTING.md) says why, and
  how a change gets into `main`.
- [Command reference](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/reference.md) · [Limits](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/limits.md) ·
  [How the engine works](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/engine-design.md) · [Engine protocol](https://github.com/Bountykai-Security/hunterkai/blob/main/docs/rpc.md) ·
  [Changelog](https://github.com/Bountykai-Security/hunterkai/blob/main/CHANGELOG.md)

HunterKai was developed in a private repository from November 2026, with heavy use of AI coding
assistants. The public history starts with one commit.

## Licence

Copyright © 2026-2027 BountyKai. HunterKai is free software under the
[GNU Affero General Public License, version 3 only](https://github.com/Bountykai-Security/hunterkai/blob/main/LICENSE). If those terms do not suit you, a
commercial licence is available from BountyKai: contact@bountykai.com.

The npm package `hunterkai` also contains packages of others under their own licences (MIT, ISC,
BSD-2-Clause and BSD-3-Clause); each licence text is in the folder of its package. The engine packages
contain libraries of others too: the file `THIRD-PARTY-NOTICES.txt` in each of them names these libraries
and has their licence texts.

"HunterKai" and "BountyKai" are names BountyKai uses for its products and itself. The licence covers the code, not the names; please
give a modified version another name.
