# HunterKai with your coding agent

HunterKai can run as a local MCP server inside Claude Code, Codex or Cursor (now Grok Build). Your
agent then scans a project, reads the evidence and submits claims, which HunterKai's engine checks.
Without that server, a rule can ask your agent to [check its changes before each
push](#check-before-each-push).

**Before you start, know what is sent.** The work happens in your own agent session, with your
agent's model and on your account; HunterKai needs no key and sends nothing itself. Your agent reads
HunterKai's answers, which quote source lines with detected secrets masked, reads your code itself, and
sends what it reads to its own provider.

HunterKai is an independent project. It is not affiliated with or endorsed by the makers of these
products.

## Set up

Install HunterKai first (`npm install -g hunterkai`). The agent is given the full paths of Node.js
and HunterKai, so register again after you move or reinstall either of them. A copy in the `npx`
cache or in a project's `node_modules` is not registered.

**Run these commands from your home folder**, not from inside a repository you do not trust. Add
`--dry-run` to see what would be registered.

### Claude Code

```sh
hunterkai mcp install --host claude-code        # register, for all your projects
claude mcp get hunterkai                        # check
claude mcp remove hunterkai --scope user        # remove
```

The check says `Connected`. It says `Not checked` in a folder you have not trusted in Claude Code yet:
run `claude` there once and accept the question, then check again. Inside Claude Code, `/mcp` shows the
server and its tools. To install again, remove first: Claude Code refuses a name it already has.

Claude Code asks before it uses a tool. To allow all of HunterKai's tools without a question, add this
rule to `permissions.allow` in your settings: `mcp__hunterkai__*`. The `scan` tool can read any folder
that you can read.

### Codex

```sh
hunterkai mcp install --host codex              # register
codex mcp list                                  # check that it is listed and enabled
codex mcp remove hunterkai                      # remove
```

`codex mcp list` does not start the server. Inside Codex, `/mcp` shows whether it is running, and its
tools. Registering again replaces the whole `hunterkai` entry in `~/.codex/config.toml`: add settings of
your own, such as a time limit, to it again.

### Cursor (now Grok Build)

```sh
hunterkai mcp install --host cursor             # adds an entry to ~/.cursor/mcp.json
```

Restart the app, then look for `hunterkai` on its Customize page. To remove it, remove it on that page,
or delete the `hunterkai` entry under `mcpServers` in `~/.cursor/mcp.json`.

We have run HunterKai in real sessions of Cursor's command line program (`cursor-agent` 2026.12.02, on
Windows). We have not checked the desktop app, or any program under the new name.

## Check before each push

```sh
hunterkai init                    # in your project: shows the rule and where it goes, and asks
hunterkai init --all-projects     # or for all your projects, in your own folders of the agents
hunterkai init --remove           # take it out again (with --all-projects, if you used that)
```

`hunterkai init` writes a short rule that your agent reads when it starts. The rule asks it to run
`hunterkai check` once before it pushes Python, JavaScript or TypeScript code, and to read the code of
each finding before it changes anything. What is real it should fix. For a false alarm it should change
nothing and tell you why. You do not have to register HunterKai for this, because your agent only runs a
command.

The answer has a part called "Less sure". In it are findings that HunterKai could not decide, and findings
of rules that are [held for review](reference.md#commands), because in our own trials AI assistants called
more findings of this kind false alarms than real ones. A report for you only counts these. Your agent gets
them with their code, and the same task: read the code, repair what is real, and otherwise change
nothing and say why. They alone never make the check end with 1.

| Agent | In a project | For all your projects |
|---|---|---|
| Claude Code | `.claude/rules/hunterkai.md` | `~/.claude/rules/hunterkai.md` |
| Codex | a section in `AGENTS.md` | a section in `~/.codex/AGENTS.md` |
| Cursor (now Grok Build) | a section in `AGENTS.md` | no file: open Customize, then Rules, and paste what `hunterkai init --all-projects --host cursor` shows |
| Other agents that read `AGENTS.md` | the same section | see the documentation of your agent |

Commit the files if everybody who works on the project should have the rule. The [command
reference](reference.md#the-rule-for-coding-agents) says which files are left alone and how the rest of
your `AGENTS.md` is kept.

**When an agent sets HunterKai up for you,** it needs three commands: `npm install -g hunterkai`,
`hunterkai init` and `hunterkai check`. Without a terminal, `init` shows the rule and writes nothing. The
agent should show it to you and run `hunterkai init --yes` only when you agree.

- **It is a request, not a gate.** An agent can overlook a rule or decide against it. A [diff scan in
  CI](continuous-integration.md) does not depend on your agent.
- **Claude Code asks before it runs the command.** To allow it without a question, add
  `Bash(hunterkai check:*)` to `permissions.allow` in your settings. `hunterkai init` does not do that for
  you, and changes no other permission either. The answer names other commands for more details, such as
  `hunterkai explain`. For those your agent still asks.
- **Claude Code does not read the rule everywhere.** It did read it in a folder that we had never opened
  with it before. In its own temporary folders for sessions it loaded no project rules, and said so only
  in its debug log. If your agent pushes without a check, start `claude` with `--debug-file <file>` and look
  for `not loading` in that file.
- **In a sandbox the command may have to run outside it.** HunterKai keeps its scans in your own folders,
  not in the project. When an agent may write only in the project, `check` ends with status 3 and says so.
  Let the agent run this command outside its sandbox. It needs no network.
- **A linked worktree needs your trust first.** Its history lies in another folder, and HunterKai follows
  that only where you allowed it. Until you run `hunterkai trust` on the worktree yourself, `check` ends
  with status 3 there and names the command. An agent that makes a worktree for each task runs into this
  each time.
- **Codex can miss the rule.** It reads an `AGENTS.override.md` in place of the `AGENTS.md` beside it, and
  stops after 32 KiB of rules. `init` tells you when it sees one of the two.
- **Your agent can judge wrongly.** Read what it says about each finding, above all where it calls one a
  false alarm.

What we tried, in December 2026:

| Agent | What we did |
|---|---|
| Claude Code 2.1.355 | Nine short runs with `claude -p`, so without its screen, on small projects we wrote for this. Nobody can answer a question there, so we had allowed edits, the tests, the Git commands and `hunterkai check` beforehand. We asked it to commit and push, mostly after a small feature that it had to write, and did not mention HunterKai. It ran `hunterkai check` before the push in all nine. In four there was an SQL injection, three times in an earlier commit that was not pushed yet: it fixed that, checked again, pushed and told us. In three there were false alarms: it changed nothing for them and said why. In one nothing was found. In one it pushed with two findings that HunterKai could not decide, and told us that it had not seen them, because the answer only counted such findings. After that run we changed the answer: it names them. Two runs used a smaller model. In both it also tried the check with a second command behind it, which the permission does not cover, and then ran the check alone. We have not tried the rule for all projects, longer sessions, pull requests, or a real problem that cannot be fixed safely. |
| Cursor's command line program 2026.12.23 | Two short runs of the same kind. It ran `hunterkai check` once before each push, left three false alarms alone and said why for each. Once it told us that the scan covered all changed files, but a text had changed too. After that run we changed the answer: it says which kinds of files count. We have not tried the desktop app. |
| Codex 0.128.0 | Not tried with a task. Its own debug command shows that the rule in `AGENTS.md` goes to the model. |

Eleven short runs on small projects say little about yours. We changed the wording of the rule after what
we saw in them. Only the last two had the present wording, both with Claude Code: in one it fixed an SQL
injection that HunterKai could not decide, in the other it left two false alarms alone. In four of the
runs with Claude Code we passed the rule on the command line, because it read none in its temporary folder.
In the other five it read the file that `hunterkai init` writes.

## A first prompt

Give the full path of the project. A relative path is taken from the project folder Claude Code names
and is refused under a host that names none. Network and device paths are refused, also behind a link.
On Windows, some links that name no drive are refused as well: give the full path of the folder they
lead to.

> Scan /full/path/to/my-project with HunterKai. Take the top candidates one at a time: read the slice
> (the code around its path) and what else you need to see, and decide whether untrusted data really
> reaches the dangerous call. Submit claims only for what you checked.
> Then read the report for the misuse findings, which the list of candidates does not hold, and look at
> each place. At the end, tell me which findings look real and why, which do not, how many Plausible
> findings there are, and what the scan did not cover.

## Let your agent fix the findings

```sh
hunterkai handover                      # write hunterkai-fixes.md, after asking
hunterkai trust .                       # once, for code you trust: HunterKai starts an agent only there
hunterkai handover --to claude-code     # also start the agent with it (or codex, cursor), after asking again
hunterkai handover --check              # later: scan again, and show what is gone and what is left
```

The file is a task for your agent, and you can read it too. For each finding it holds what may be wrong,
the evidence line by line, how to fix it and when it is done. The agent is told to read the code first, and
to change nothing where a finding is not a real problem. Do not commit the file: it lists weaknesses of
your code.

The task also says what counts as real, here and in the answer of `hunterkai check`. A finding is real when
somebody who should not be able to can do what it describes, even if they need an account or the damage is
small. It is not real when the code stops it, when nothing there needs protecting, when only the people who
install the program choose the value and the default is safe, or when only your project's tests and
developers run the code.

After these findings the file has a part called "Less sure", when there is room for it: findings of rules
that are [held for review](reference.md#commands). It begins by saying that most of them are likely to be
false alarms, that nothing there is to be changed without a real problem, and that "not a real problem" is
a good answer. When HunterKai has only such findings, it says so before it asks whether to write the file.
A finding of this kind that your agent left as it is does not count as left afterwards. To hand over exactly
the findings you choose, name them with `--ids`: each is then a task like any other.

In the interactive app (`hunterkai`), press `a` in the results. It writes the same file, with the part
"Less sure", and starts the agent, with the same questions, and compares when the agent has ended. When
there is nothing to read first, the findings that HunterKai could not decide are the tasks, before that
part. After a scan of a change, only findings of the change go into the file. When you press `a` on one
finding or after a search, only those findings go into it, each as a task like any other.

You can also stay in your agent when HunterKai is registered. In Claude Code, type `/` and choose
`mcp__hunterkai__fix_findings`: the agent gets the findings of the last scan as the same task, without a
file.

- **Your agent changes the code, not HunterKai.** Read its changes before you commit them, and run your
  tests.
- **"No longer found" is not proof of a fix.** It means that a new scan does not report the finding any
  more, and that HunterKai knows of no other reason for that. Where it knows of one, it says that it
  cannot tell.
- **A finding that was fixed with a check can still be reported.** HunterKai cannot work out whether a
  check is good enough. It says so when it sees a new check, and it does not notice a second check of a
  kind that was there before. Read the check and decide.
- **Give your agent only a `hunterkai-fixes.md` that HunterKai wrote.** One that came with a project you
  downloaded can hold orders of somebody else.
- **HunterKai starts an agent only in a folder you marked as trusted** (`hunterkai trust .`), because an
  agent can change files and run programs. In code you do not trust, leave `--to` out: HunterKai then
  writes the file and starts nothing. With `--to` it refuses there, and writes nothing either.

What we tried, in December 2026:

| Agent | What we did |
|---|---|
| Claude Code 2.1.355 | Two short runs with `claude -p`, so without its screen, on a small project we wrote for this, with five findings. In one run it had the file, in the other only HunterKai's tools. Both times it fixed four findings, left the fifth unchanged because it was a false alarm, scanned again and said what was left. It lists the `fix_findings` prompt. We have not run that prompt in it yet, and we tested `--to` and the app's `a` with a stand-in program, not with Claude Code itself. |
| Codex 0.128.0 | It starts, and lists HunterKai as its server with the settings we pass. We have not tried fixing findings with it. |
| Cursor's `cursor-agent` | Not tried with a hand-over; we only read its help for that. In trial sessions without one, it scanned projects and judged findings with HunterKai's tools. |

Two runs on a small project say little about yours. The [command
reference](reference.md#hand-over-to-a-coding-agent) says exactly what is written, started and compared.

## What to expect

- **The engine decides, not the agent.** A candidate becomes "agent-observed" when the agent submits
  all four claims the engine requires (`flows`, `source_controlled`, `reaches_position` and
  `no_class_sanitizer`) and every claim it submits verifies. If the path holds a check that may
  protect it, it stays a candidate.
- **Agent-observed is not proof.** It means the claims agree with the engine's evidence, not that the
  finding is real. Most candidates on real code may be false alarms.
- **The candidates are not all findings.** The answer to a scan says how many others there are. The
  `report` tool lists the misuse findings, such as a session cookie without `Secure`, with how to fix them. Plausible
  findings are only counted, until your agent asks `top_candidates` for the tier `plausible`; in a
  terminal, `hunterkai scan <folder> --show plausible` lists them. None of them is confirmed, but some can
  be real: each says what keeps it uncertain. Those of rules that are held for review have a list of their
  own, the tier `held`. Ask your agent for it after the other findings, when you want a thorough look.
- **Agent-observed findings are not in the default list.** Ask your agent for the
  findings whose claims the engine confirmed (the tool `list_validated`).
- **A long list of candidates comes in pages.** Your agent gets 20 at a time by default, with which of
  how many they are and the offset to go on with; an answer holds at most 24,000 characters. To get
  every candidate yourself, run `hunterkai scan . --format json --output report.json` in a terminal.
  The JSON report holds up to 5,000 findings, and says so when there are more. The text report lists a
  few of each rule and counts the rest.
- **A running scan cannot be stopped by the agent.** On a large project, wait for it, or close the
  agent's session.
- **A scan can end without being complete.** When the first line of the `scan` tool's answer ends with
  "done, but not complete", a stage of the scan failed and findings may be missing. The agent should
  say so and scan again.
- **A scan also has work limits.** When it reaches one, findings can be missing although the answer says
  "done". The `coverage` tool names the limit as `capped`.
- **HunterKai's tools cannot create, dismiss or delete a finding.** An agent that can run commands or
  edit files can still change the files in `.hunterkai/`, so review those changes.
- **You hear nothing about newer versions here.** Over MCP, HunterKai never asks npm for one. Run
  `hunterkai` in a terminal from time to time, or look at the
  [releases](https://github.com/Bountykai-Security/hunterkai/releases), to hear about newer and withdrawn
  versions.

## Remove everything

Take the rule out before you uninstall, because its command goes with the package: run
`hunterkai init --remove` in each project where you wrote it, and `hunterkai init --all-projects --remove`
if you or the app wrote it for all your projects. If you pasted it into Cursor, remove it there under
Customize, Rules. Then remove the registration as shown above.

Then run `hunterkai config path`, which prints your configuration file and the directory with your stored
scans. Uninstall with `npm uninstall -g hunterkai`, and delete that directory and the folder that holds the
configuration file: your trusted folders and route policies are in it too. In your projects, two things stay
until you delete them: `hunterkai-fixes.md`, and `.hunterkai/` with your dismissals, your baseline and, in a
project you trusted, its route policy.

The [command reference](reference.md#agent-mode-mcp) lists every tool and says exactly what is
registered.
