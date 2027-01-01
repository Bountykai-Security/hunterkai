# Changelog

What changes for people who use HunterKai. Before 1.0, any 0.x release may change commands, output
formats and which findings are listed.

## 0.1.0 (2027-01-01)

The first public version, a preview.

### What it does

- **Scans Python and JavaScript/TypeScript code** with an engine that uses no AI, never runs the
  code and makes no network call.
- **Follows untrusted data to dangerous calls**, across functions and files, and records each path so
  that `hunterkai explain` can replay it step by step.
- **Finds local misuse** that needs no data flow, such as keys of a known format in the code and, in
  Python, disabled TLS checks and a secret that falls back to a text when nobody has set it.
- **Says how strong each finding is** with a tier, and records in a coverage ledger what it did not
  analyse, as far as it can tell.
- **Keeps tests, development and sample data apart.** Data-flow findings in code for tests and examples
  are counted and not listed, and most local rules do not run there. What it finds in settings for
  development, or in a program that fills a database with sample data, is Plausible when your project shows
  that nothing else uses them.
- **Scans code you did not write.** `hunterkai audit` ignores the HunterKai settings that a repository
  brings with it, and lists them in the coverage ledger.
- **Writes text, JSON, SARIF and Markdown reports.** `hunterkai verify` scans again and says whether the
  result is the same.
- **Fits into a project:** diff scans for pull requests, baselines, dismissals, a route inventory and
  a route policy that you accept. A dismissal or a baseline entry ends when the code of its finding
  changes. A diff scan names a new way into an old finding.
- **Checks what you are about to push.** `hunterkai check` looks at your changes, those that are not
  committed yet included, and tells you or your coding agent what to look at first. It works out by
  itself what to compare with. What it is less sure of comes last, with the reason and the code.
- **Asks your coding agent to check before it pushes.** `hunterkai init` writes a short rule into your
  project, or for all your projects, after it showed you the text and the places. The app asks the same
  after you connected your agent. `--remove` takes the rule out again. It is a request, and an agent can
  overlook it.
- **Works in a terminal** as single commands or as an interactive app, **and in your coding agent**
  (Claude Code, Codex, or Cursor, now Grok Build) through a local MCP server.
- **Leads you through the results in the app.** The first start asks one question. A running scan shows
  its stages and how much of the code it has read. Then the app opens the findings, says in plain words
  what is wrong and how to fix it, gives them to your coding agent and says afterwards what is left. A
  menu offers what to do next.
- **Hands findings to your coding agent.** `hunterkai handover` writes them to a file as a task for
  Claude Code, Codex or Cursor, can start the agent after asking you, and shows afterwards what is no
  longer found, what is left and what HunterKai cannot tell. The task says what your agent is to read
  before it decides, what counts as a real problem and what does not, and when to ask you. Inside the
  agent, the prompt `fix_findings` and the tool `compare_scans` do the same.
- **Shows your agent more than you.** Findings of rules that are held for review (see the limits below) are
  only counted in a report. Your agent gets them in a part of their own, after the others and marked as
  likely false alarms. It is to read the code of each one and to change nothing without a real problem.
- **Can ask a model to judge candidates** with your own API key and a spending limit. This is
  experimental and off unless you ask for it.
- **Tells you about newer versions, and about a version we had to withdraw.** For that it asks npm
  once a day, in a terminal. The question says nothing about you or your code, and you can [switch it
  off](docs/reference.md#newer-and-withdrawn-versions).

### Limits

- **Precision is unmeasured, and so is what HunterKai misses.** Before this release AI assistants read
  findings from scans of open-source applications that HunterKai had never seen, and called most of them
  false alarms. No person has checked their labels. We fixed some of the largest causes we found.
  Expect more.
- HunterKai applies the sanitizers it knows. It does not yet evaluate most checks in your code, so a
  candidate may already be protected. A finding behind a check that it sees but cannot work out is
  Plausible: the default report counts it and does not list it.
- When your code refuses internal addresses before a request, that alone does not hold a server-side request
  forgery back: in JavaScript and TypeScript it stays in the default list, and in Python the whole rule is
  held for review (see below). The finding says where your code looks at the address, when HunterKai saw it.
  HunterKai does not judge whether such a check is complete.
- A signature that your code checks over the address, and a comparison of the host with a list of allowed
  hosts, hold a server-side request forgery at Plausible, also when such a test is not enough.
- Data from a login token counts as untrusted, also when your code checked the signature, because the scan
  cannot see who chose the value. In Python the check changes nothing about such a finding, and many of them
  can be harmless. In JavaScript they are Plausible when HunterKai sees that check.
- Twenty-six rules are held for review in this version, because in our own trials AI assistants called more
  of their findings false alarms than real ones. Their findings are Plausible, so the default report counts
  them and does not list them; `--show plausible` does. Among them are server-side request forgery and path
  traversal in Python, open redirects, mass assignment, debug mode that Python code switches on in Django or
  Flask, the two rules for workflows of GitHub Actions, and passwords and keys that only their name gives
  away.
- Six more rules, among them SQL injection and, in Python, command injection and slow regular expressions,
  are held only for findings whose data is handed to another function of your project on its way to the
  dangerous call. The direct ones are listed. The README [names all these
  rules](README.md#what-it-looks-for).
- Requests are followed only for the [frameworks HunterKai models](docs/supported-frameworks.md), and
  command-line arguments, standard input and environment variables are not treated as untrusted.
- Some common forms of code give no finding. A password inside an address, such as
  `postgres://user:password@host/name`, is not reported, and neither is a key in a file that HunterKai does
  not search, such as a `Dockerfile`. What a middleware stores for a later function is not followed, and in
  JavaScript neither is what `push()` adds to a list. [Supported frameworks and
  libraries](docs/supported-frameworks.md) names more of them.
- A diff scan is not a complete gate for pull requests from forks.
- A scan has work limits. When it reaches one, findings can be missing, and the coverage ledger names the
  limit. The ledger also names a file that needs more memory or time than one file may use. Where that
  happens can change between versions.
- Chat with a model and `/fix` in the interactive app are not in this version.

[All known limits](docs/limits.md) has the details and the others.

### Not tested

- Alpine Linux and other systems without glibc, Linux with a glibc older than 2.35, and Windows on
  ARM. The published packages do not support them.
- Windows 10, macOS before version 15, and the app in a Windows Terminal window. On macOS, and on Linux
  with an arm64 processor, only automatic tests ran: nobody has used HunterKai there by hand.
- How well a coding agent works with HunterKai, beyond short sessions with Claude Code and with
  Cursor's command line program (`cursor-agent`, on Windows). Codex starts HunterKai and lists its tools,
  but we have run no session with a model there. Cursor's desktop app was not tried.
- Starting an agent from the app or with `hunterkai handover --to`, other than with a stand-in
  program.
- The pull request job and the upload of a SARIF file on GitHub itself. We ran the commands of the job
  on our own machines, and checked the files against the SARIF format.
- News about a newer or a withdrawn version with npm itself: before this release npm had only an empty
  placeholder for the name. It was tested with a stand-in.
- Judging with your own key against the Anthropic API, as it is in this release. We used it with that API
  during the development. What we changed after that was tested with simulated answers, and most of it with
  live calls to one other provider, through the OpenAI-compatible API.
- What a model judge gets right and wrong, on a sample large enough to say. We ran it on small public
  training applications only.
