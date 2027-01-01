/**
 * The `hunterkai` command line: commands, options and exit codes. With no command, in a terminal,
 * it opens the interactive app (`src/tui`); elsewhere it prints the help.
 *
 * Each command's module is loaded when the command runs, so `--help`, `--version` and every
 * command start without loading the others (the MCP server's and the model judge's in
 * particular); the option choices the command line shows come from `commands/option-choices`.
 *
 * Exit codes: 0 when nothing matches `--fail-on`, 1 when `--fail-on` matches, 2 for a usage or
 * configuration error, 3 when HunterKai could not complete, a stage of the scan failed, a full
 * scan with `--fail-on` found no Python or JavaScript/TypeScript file, or a call to the model of a
 * `--byok` scan failed for a candidate that `--fail-on validated` could count.
 *
 * @module
 */

import { Command, CommanderError, InvalidArgumentError, Option } from 'commander';

import { asHunterkaiError, commandContext, type CliDeps, type CommandContext } from './commands/context.js';
import type { CheckOptions } from './commands/check.js';
import type { HandoverOptions } from './commands/handover.js';
import type { InitOptions } from './commands/init.js';
import { MCP_HOSTS, VERIFY_FORMATS } from './commands/option-choices.js';
import type { PolicyOptions } from './commands/policy.js';
import type { ScanOptions } from './commands/scan.js';
import { EXIT, HunterkaiError, UsageError, type ExitCode } from './errors.js';
import type { CliIo } from './io.js';
import { escapeLine, withoutRunnerCommands } from './escape.js';
import { APP_FEATURES, usesOwnModel } from './features.js';
import { TIERS_HELP, parseTierList } from './tiers.js';
import { interactiveBlocker, plainFallbackHint, sayStarting } from './tui/terminal.js';
import { REPORT_FORMATS, SEVERITIES, type ReportFormat, type Tier } from './types.js';

export type { CliDeps } from './commands/context.js';

/** The help line of the app's price flag, which has a use only in a version whose app calls a model. */
const STALE_PRICES_HELP = usesOwnModel(APP_FEATURES)
  ? `
  hunterkai --allow-stale-prices   opens it and accepts a model price table 90 or more days old,
                                   for that run only (see the BYOK section of the README)`
  : '';

/** Said when what stands in place of a command is like none of them, as in `hunterkai .`. */
const SCAN_HINT = 'To scan a folder: hunterkai scan <folder>, for example hunterkai scan .';

const EXIT_HELP = `
Exit codes:
  0  success, and nothing matched --fail-on
  1  a finding matched --fail-on (in a diff scan: a new finding; by default there, a candidate
     or a stronger tier), check found something new or a file that Git holds in another version
     than the disk, an ignore rule of the repository hid a changed source file from check or
     from a diff scan (except with --fail-on none), verify found a difference, or handover
     found that something is left or that it cannot tell
  2  usage or configuration error
  3  HunterKai could not complete (engine missing or refused, crash, I/O error), check could not
     read what changed, a stage of the scan failed, so its report is not complete and findings
     may be missing, a full scan with --fail-on found no Python or JavaScript/TypeScript file, or
     calls to the model of --byok failed: one is enough when --fail-on names validated, and with
     any other tier it takes a scan in which no candidate could be judged

Interactive app:
  hunterkai                        opens it in a terminal${STALE_PRICES_HELP}
  In the app, /help lists its commands, among them /scan [path] --diff <base>, /routes (the
  route inventory, a page at a time) and /policy (status, draft, accept).

HunterKai never runs the code it scans, and a scan without --byok makes no network call. Once a
day, in a terminal, HunterKai asks npm whether there is a newer version. That sends nothing about
you or your code; switch it off with: hunterkai config set updates.check false

An empty report does not mean the code is secure.`;

/** The commands that also tell a person at a terminal about newer and withdrawn versions of HunterKai. */
const COMMANDS_WITH_UPDATE_NOTICE: ReadonlySet<string> = new Set(['scan', 'audit', 'explain']);

function tierOption(option: string): (value: string) => Tier[] {
  return (value: string) => {
    try {
      return parseTierList(value, option);
    } catch (error) {
      throw new InvalidArgumentError(error instanceof Error ? error.message : 'invalid tier list');
    }
  };
}

function budgetOption(value: string): number {
  if (!/^\d+(\.\d+)?$/.test(value.trim())) throw new InvalidArgumentError('the budget is a dollar amount such as 10 or 2.50');
  const usd = Number(value);
  if (!Number.isFinite(usd) || usd <= 0 || usd > 100_000) {
    throw new InvalidArgumentError('the budget must be more than 0 and at most 100000 dollars');
  }
  return usd;
}

interface RawScanOptions {
  byok?: boolean;
  /** `true` with `--skeptic`, `false` with `--no-skeptic`, absent with neither. */
  skeptic?: boolean;
  budget: number;
  format: ReportFormat;
  output?: string;
  show?: Tier[];
  failOn?: Tier[];
  sarifInclude?: Tier[];
  audit?: boolean;
  allowStalePrices?: boolean;
  includeTests?: boolean;
  routes?: boolean;
  bundle?: string;
  diff?: string;
  changedFiles?: string;
  baseResults?: string;
}

/** How a route policy is accepted, for the help text of `policy accept`. */
const POLICY_ACCEPT_HELP = `
Acceptance is a person's step: a run an agent host starts (CLAUDECODE, CODEX_SANDBOX,
CODEX_SANDBOX_NETWORK_DISABLED or CURSOR_AGENT set) is refused, and so is a run without a
terminal or in CI.
HunterKai shows the policy as the engine reads it and asks; only y or yes writes the acceptance
record beside the policy. The interactive app's /policy accept follows the same rule.`;

/** What a hand-over does and does not do, for its help text. */
const HANDOVER_HELP = `
HunterKai takes the last scan of the directory, or scans it when a file changed since. It hands
over the open findings outside test code, the most severe first, at most 30 at a time. Findings of
rules held for review follow in a part of their own, "Less sure".

  hunterkai handover                    writes hunterkai-fixes.md, after asking
  hunterkai handover --to claude-code   also starts Claude Code with it, after asking again;
                                        only in a directory you marked as trusted
  hunterkai handover --check            scans again: no longer found, still found, new, and what
                                        HunterKai cannot tell; exit 0 when nothing is left of the
                                        file, 1 when something is or HunterKai cannot tell. A
                                        finding from the part "Less sure" may be left

Do not commit the file: it lists weaknesses of your code.`;

/** What a check compares and how it ends, for its help text. */
const CHECK_HELP = `
It is made for a coding agent that has changed code and is about to push it, and a person can use
it too. It compares the files on disk, those that are not committed yet included, with the last
commit of your branch that is pushed. When none is pushed yet, it checks everything. When all of it
is pushed, it compares the whole branch with the main one, as a pull request does. It never asks
anything, runs none of your code and sends nothing.

Exit codes: 0 when there is nothing new, or only findings that HunterKai is less sure of, 1 when there
is a finding to look at, when the last commit or the index holds another version of a changed file than
the disk or when an ignore rule of the repository hides a changed source file, 2 for a wrong option, and
3 when HunterKai could not check. The last line of the answer says it in words. Nothing new does not
mean that the code is secure.`;

/** What the rule for coding agents is and where it goes, for the help text of `init`. */
const INIT_HELP = `
The rule asks the agent to run hunterkai check before it pushes, to read the code of each finding
before it changes anything, and to tell you what is left. It goes to
  .claude/rules/hunterkai.md   for Claude Code
  AGENTS.md                    for Codex, Cursor and other agents, as a section of its own
With --all-projects it goes into your own folders of Claude Code and Codex instead, and HunterKai
shows you the text to paste into Cursor.

HunterKai shows every place and the whole text first, and asks. What else is in these files stays as
it is. The rule is a request: an agent can overlook it. No permission of an agent is changed.

Exit codes: 0 when it is done, when there is nothing to do and when you say no, 2 for a wrong option
or when there is no terminal to ask in, and 3 when a file could not be changed or the agent has no
folder for the rule.`;

/** How dismissals and baselines are confirmed, for the help text. */
const CONFIRMATION_HELP = `
Confirmation: a command an agent host runs (CLAUDECODE, CODEX_SANDBOX,
CODEX_SANDBOX_NETWORK_DISABLED or CURSOR_AGENT set) is refused. On a terminal HunterKai shows
what it will write and asks; only y or yes goes on, and --yes does not skip the question. Without a terminal it
refuses, unless --yes is given on a CI run (the CI environment variable set): a person's own CI
job. The MCP server and the chat's model have no tool for it. The engine writes the file in
.hunterkai/; scans honour it only in a trusted repository (hunterkai trust), and only while the
finding's evidence is unchanged.`;

function addScanOptions(command: Command, withAudit: boolean): Command {
  command
    .option('--byok', 'experimental: judge candidates with your own model provider key (see hunterkai config)')
    .option('--budget <usd>', 'BYOK spending limit for this scan, in US dollars', budgetOption, 10)
    .option('--skeptic', 'with --byok: also run the skeptic pass that lets the model object to a finding (default: byok.skeptic, off)')
    .option('--no-skeptic', 'with --byok: skip the skeptic pass, whatever byok.skeptic says')
    .addOption(new Option('--format <format>', 'report format').choices(REPORT_FORMATS).default('text'))
    .option('--output <file>', 'write the report to this file instead of standard output')
    .option(
      '--show <tiers>',
      'list every finding of these tiers (comma-separated, "all" or "none"; default: a few of each rule)',
      tierOption('--show'),
    )
    .option('--routes', 'list the routes HunterKai found, with the checks it recognised on them')
    .option(
      '--fail-on <tiers>',
      'exit with status 1 when an open finding is in one of these tiers (in a diff scan: a new one; default there: candidate and stronger)',
      tierOption('--fail-on'),
    )
    .option('--sarif-include <tiers>', 'tiers emitted as SARIF results', tierOption('--sarif-include'))
    .option('--allow-stale-prices', 'accept a BYOK price table that is 90 or more days old')
    .option('--include-tests', 'list findings in test, fixture or example code too, and let them match --fail-on')
    .option('--bundle <file>', "also write the scan's verify bundle to this file")
    .option('--diff <base>', 'diff scan: report the findings that touch what changed since this Git revision (the whole tree is analysed)')
    .option('--changed-files <file>', 'diff scan against a list of changed paths, one per line, relative to the scanned directory')
    .option('--base-results <file>', 'with --diff or --changed-files: the JSON report of a scan of the base; a finding it holds is new only when more is wrong with it now');
  command.addHelpText('after', TIERS_HELP);
  if (withAudit) command.option('--audit', 'untrusted mode: ignore in-tree .hunterkai/ settings');
  return command;
}

function scanOptions(raw: RawScanOptions, audit: boolean): ScanOptions {
  const options: ScanOptions = { budget: raw.budget, format: raw.format, audit };
  if (raw.byok) options.byok = true;
  if (raw.skeptic !== undefined) options.skeptic = raw.skeptic;
  if (raw.output !== undefined) options.output = raw.output;
  if (raw.show) options.show = raw.show;
  if (raw.failOn) options.failOn = raw.failOn;
  if (raw.sarifInclude) options.sarifInclude = raw.sarifInclude;
  if (raw.allowStalePrices) options.allowStalePrices = true;
  if (raw.includeTests) options.includeTests = true;
  if (raw.routes) options.routes = true;
  if (raw.bundle !== undefined) options.bundle = raw.bundle;
  if (raw.diff !== undefined) options.diff = raw.diff;
  if (raw.changedFiles !== undefined) options.changedFiles = raw.changedFiles;
  if (raw.baseResults !== undefined) options.baseResults = raw.baseResults;
  return options;
}

function buildProgram(ctx: CommandContext, setExit: (code: ExitCode) => void): Command {
  const program = new Command('hunterkai');
  program
    .description('Engine-led code security auditor for Python and JavaScript/TypeScript (0.1 preview)')
    .version(ctx.pkg.version, '-V, --version', 'print the version')
    .helpOption('-h, --help', 'show help')
    .addHelpText('after', EXIT_HELP)
    .showHelpAfterError('(run with --help for usage)')
    .exitOverride()
    .configureOutput({
      writeOut: (text) => ctx.io.stdout.write(text),
      // Names what was on the command line, which can be a file name of the scanned project.
      writeErr: (text) => ctx.io.stderr.write(withoutRunnerCommands(text)),
    });

  addScanOptions(
    program.command('scan').description('scan a directory (default: the current one)').argument('[path]', 'directory to scan', '.'),
    true,
  ).action(async (target: string, raw: RawScanOptions) => {
    const { scanCommand } = await import('./commands/scan.js');
    setExit(await scanCommand(ctx, target, scanOptions(raw, raw.audit === true)));
  });

  addScanOptions(
    program.command('audit').description('scan code you did not write, in untrusted mode').argument('<path>', 'directory to audit'),
    false,
  ).action(async (target: string, raw: RawScanOptions) => {
    const { scanCommand } = await import('./commands/scan.js');
    setExit(await scanCommand(ctx, target, scanOptions(raw, true)));
  });

  program
    .command('explain')
    .description('explain one finding: what is wrong, the evidence, and how to fix it')
    .argument('<id>', 'finding id (HK-0001) or occurrence id (hk1-…)')
    .option('--scan <scan-id>', 'the scan the id belongs to (default: the latest scan of --path)')
    .option('--path <dir>', 'the scanned directory (default: the current one)')
    .option('--full', 'show the advice in full, which can add code examples and, for some findings, when they do not apply')
    .option('--details', "add the engine's own facts: spec atoms, call edges, the region analysed, ids")
    .action(async (id: string, options: { scan?: string; path?: string; full?: boolean; details?: boolean }) => {
      const { explainCommand } = await import('./commands/explain.js');
      setExit(await explainCommand(ctx, id, options));
    });

  program
    .command('handover')
    .alias('handoff')
    .description('write the findings to a file your coding agent can work through, and see afterwards what is left')
    .addHelpText('after', HANDOVER_HELP)
    .argument('[path]', 'the scanned directory', '.')
    .addOption(new Option('--to <agent>', 'also start this agent with the file, after asking').choices(MCP_HOSTS))
    .option('--check', 'scan again and show which findings of the last file are left')
    .option('--ids <ids>', 'hand over these findings (comma-separated ids, at most 30)')
    .addOption(new Option('--severity <severity>', 'hand over findings of this severity and above').choices(SEVERITIES))
    .option('--output <file>', 'write the file here instead of hunterkai-fixes.md in the scanned directory')
    .option('--yes', 'write the file without asking (starting an agent is always asked)')
    .action(async (target: string, options: HandoverOptions) => {
      const { handoverCommand } = await import('./commands/handover.js');
      setExit(await handoverCommand(ctx, target, options));
    });

  program
    .command('check')
    .description('check what you are about to push: the findings that your changes open or touch')
    .addHelpText('after', CHECK_HELP)
    .argument('[path]', 'the folder to check, in a Git repository', '.')
    .option('--since <revision>', 'compare with this Git revision instead of the one HunterKai chooses')
    .action(async (target: string, options: CheckOptions) => {
      const { checkCommand } = await import('./commands/check.js');
      setExit(await checkCommand(ctx, target, options));
    });

  program
    .command('init')
    .description('ask your coding agents to check their changes before they push: write that rule into a project, or for all your projects')
    .addHelpText('after', INIT_HELP)
    .argument('[path]', 'the project (default: the current directory)')
    .addOption(new Option('--host <host>', 'only for this agent').choices(MCP_HOSTS))
    .option('--all-projects', 'for all your projects, in your own folders of the agents')
    .option('--dry-run', 'show what would be written, change nothing')
    .option('--yes', 'do not ask')
    .option('--remove', 'take the rule out again, and nothing else')
    .action(async (target: string | undefined, options: InitOptions) => {
      const { initCommand } = await import('./commands/init.js');
      setExit(await initCommand(ctx, target, options));
    });

  program
    .command('trust')
    .description("mark a repository trusted (recorded in your configuration, outside the repository)")
    .argument('[path]', 'repository directory')
    .option('--remove', 'remove the trust record')
    .option('--list', 'list trusted repositories')
    .action(async (target: string | undefined, options: { remove?: boolean; list?: boolean }) => {
      const { trustCommand } = await import('./commands/trust.js');
      setExit(await trustCommand(ctx, target, options));
    });

  const history = program
    .command('history')
    .description(
      usesOwnModel(APP_FEATURES)
        ? 'list or delete the conversations the chat keeps per repository (in your state directory)'
        : 'list or delete stored conversations (this version stores none)',
    );
  history
    .command('list', { isDefault: true })
    .description('list the stored conversation of a repository, or of every repository')
    .argument('[path]', 'repository directory (default: the current one)')
    .option('--all', 'every repository, not just one')
    .action(async (target: string | undefined, options: { all?: boolean }) => {
      const { historyListCommand } = await import('./commands/history.js');
      setExit(await historyListCommand(ctx, target, options));
    });
  history
    .command('delete')
    .description('delete the stored conversation of a repository, or of every repository, after asking')
    .argument('[path]', 'repository directory (default: the current one)')
    .option('--all', 'every repository, not just one')
    .option('--yes', 'do not ask first')
    .action(async (target: string | undefined, options: { all?: boolean; yes?: boolean }) => {
      const { historyDeleteCommand } = await import('./commands/history.js');
      setExit(await historyDeleteCommand(ctx, target, options));
    });

  const policy = program
    .command('policy')
    .description("check, draft and accept a repository's route policy (which routes need authentication or a role)");
  policy
    .command('status', { isDefault: true })
    .description('show the route policy as a scan finds it, and whether it is in force')
    .argument('[path]', 'repository directory (default: the current one)')
    .option('--outside', 'the policy kept in your configuration, outside the repository')
    .action(async (target: string | undefined, options: PolicyOptions) => {
      const { policyStatusCommand } = await import('./commands/policy.js');
      setExit(await policyStatusCommand(ctx, target, options));
    });
  policy
    .command('init')
    .description('scan the repository and write a draft policy from its route inventory (suggestions only)')
    .argument('[path]', 'repository directory (default: the current one)')
    .option('--outside', 'keep the policy in your configuration, outside the repository (read by untrusted scans too)')
    .option('--force', 'replace an existing policy with a new draft')
    .action(async (target: string | undefined, options: PolicyOptions) => {
      const { policyInitCommand } = await import('./commands/policy.js');
      setExit(await policyInitCommand(ctx, target, options));
    });
  policy
    .command('accept')
    .description('review and accept the route policy, at a terminal (never over MCP or in CI)')
    .addHelpText('after', POLICY_ACCEPT_HELP)
    .argument('[path]', 'repository directory (default: the current one)')
    .option('--outside', 'the policy kept in your configuration, outside the repository')
    .option('--by <name>', 'your name for the acceptance record (default: your user name)')
    .action(async (target: string | undefined, options: PolicyOptions) => {
      const { policyAcceptCommand } = await import('./commands/policy.js');
      setExit(await policyAcceptCommand(ctx, target, options));
    });

  program
    .command('dismiss')
    .description('dismiss a finding with a reason, after you confirm it (--list, --remove <id>)')
    .addHelpText('after', CONFIRMATION_HELP)
    .argument('[id]', 'finding id (HK-0001) or occurrence id (hk1-…) of the latest scan of --path')
    .option('--reason <text>', 'why the finding is not a vulnerability')
    .option('--scan <scan-id>', 'the scan the id belongs to (default: the latest scan of --path)')
    .option('--path <dir>', 'the repository (default: the current directory)')
    .option('--by <name>', 'who dismisses it (default: your user name)')
    .option('--yes', 'confirm on a CI run without a terminal (refused elsewhere)')
    .option('--list', 'list the dismissals, lapsed ones marked')
    .option('--remove <id>', 'remove the dismissal of a finding (it is open again)')
    .action(async (id: string | undefined, options: { reason?: string; scan?: string; path?: string; by?: string; yes?: boolean; list?: boolean; remove?: string }) => {
      const { dismissCommand } = await import('./commands/dismiss.js');
      setExit(await dismissCommand(ctx, id, options));
    });

  program
    .command('baseline')
    .description("scan and accept the current findings as the repository's baseline, after you confirm it (--show)")
    .addHelpText('after', CONFIRMATION_HELP)
    .argument('[path]', 'repository directory (default: the current one)')
    .option('--scan <scan-id>', 'accept the findings of this scan instead of scanning')
    .option('--by <name>', 'who accepts them (default: your user name)')
    .option('--yes', 'confirm on a CI run without a terminal (refused elsewhere)')
    .option('--show', 'list the baseline entries, lapsed ones marked')
    .action(async (target: string | undefined, options: { scan?: string; by?: string; yes?: boolean; show?: boolean }) => {
      const { baselineCommand } = await import('./commands/baseline.js');
      setExit(await baselineCommand(ctx, target, options));
    });

  program
    .command('verify')
    .description('scan a checkout again and compare it with a verify bundle; exit 1 on any difference')
    .argument('<bundle>', 'a verify bundle file, or a scan id')
    .option('--path <dir>', 'the checkout to re-derive from (default: the current directory)')
    .addOption(new Option('--format <format>', 'output format').choices(VERIFY_FORMATS).default('text'))
    .action(async (bundle: string, options: { path?: string; format: (typeof VERIFY_FORMATS)[number] }) => {
      const { verifyCommand } = await import('./commands/verify.js');
      setExit(await verifyCommand(ctx, bundle, options));
    });

  const mcp = program.command('mcp').description('serve HunterKai to your agent host over MCP (stdio)');
  mcp
    .command('serve', { isDefault: true })
    .description('serve MCP over standard input and output (the default)')
    .action(async () => {
      const { mcpServeCommand } = await import('./commands/mcp.js');
      setExit(await mcpServeCommand(ctx));
    });
  mcp
    .command('install')
    .description('register HunterKai with an agent host, through the host\'s own command or configuration')
    .addOption(new Option('--host <host>', 'agent host').choices(MCP_HOSTS).makeOptionMandatory())
    .option('--dry-run', 'print what would run, change nothing')
    .action(async (options: { host: string; dryRun?: boolean }) => {
      const { mcpInstallCommand, parseHost } = await import('./commands/mcp.js');
      const exitCode = await mcpInstallCommand(ctx, { host: parseHost(options.host), ...(options.dryRun ? { dryRun: true } : {}) });
      if (exitCode === EXIT.ok && options.dryRun !== true) ctx.print.line('To have your agent check its changes before it pushes, run in your project: hunterkai init');
      setExit(exitCode);
    });

  const config = program.command('config').description('provider settings, keys and engine path (stored outside every repository)');
  config
    .command('get', { isDefault: true })
    .description('show settings (keys masked)')
    .argument('[key]', 'one key')
    .action(async (key: string | undefined) => {
      const { configGet } = await import('./commands/config.js');
      setExit(await configGet(ctx, key));
    });
  config
    .command('set')
    .description('set a key; for keys.* pass - and type the key on standard input')
    .argument('<key>', 'key, for example byok.model')
    .argument('<value>', 'value, or - for keys read from standard input')
    .action(async (key: string, value: string) => {
      const { configSet } = await import('./commands/config.js');
      setExit(await configSet(ctx, key, value));
    });
  config
    .command('unset')
    .description('remove a key')
    .argument('<key>', 'key')
    .action(async (key: string) => {
      const { configUnset } = await import('./commands/config.js');
      setExit(await configUnset(ctx, key));
    });
  config
    .command('path')
    .description('print where the configuration and state live')
    .action(async () => {
      const { configPath } = await import('./commands/config.js');
      setExit(configPath(ctx));
    });

  program
    .command('version')
    .description('print versions and whether an undamaged engine is installed')
    .action(async () => {
      const { versionCommand } = await import('./commands/version.js');
      setExit(await versionCommand(ctx));
    });

  return program;
}

/** Run the CLI with `argv` (without the node and script paths). Returns the exit code. */
export async function run(argv: readonly string[], io: CliIo, deps: CliDeps = {}): Promise<ExitCode> {
  let ctx: CommandContext;
  try {
    ctx = commandContext(io, deps);
  } catch (error) {
    io.stderr.write(`hunterkai: ${escapeLine(asHunterkaiError(error).message)}\n`);
    return EXIT.failure;
  }
  // No command: the interactive app, in a terminal. It is loaded only here, so commands start fast.
  // `hunterkai` and `hunterkai --allow-stale-prices` open the app; the flag keeps an old price table for that run.
  const opensApp = argv.length === 0 || (argv.length === 1 && argv[0] === '--allow-stale-prices');
  const blocker = opensApp ? interactiveBlocker(io) : 'a command was given';
  if (blocker === undefined) {
    const { runInteractive } = await import('./tui/run-interactive.js').finally(sayStarting(io.stdout));
    return runInteractive(ctx, argv.length === 1 ? { allowStalePrices: true } : {});
  }
  // Told after everything else. It runs beside the command, which never waits for it.
  let notice: Promise<((exitCode: ExitCode) => Promise<void>) | undefined> | undefined;
  const exitCode = await runCommand(ctx, argv, opensApp ? blocker : undefined, (command) => {
    if (!COMMANDS_WITH_UPDATE_NOTICE.has(command) || io.stdout.isTTY !== true || io.stderr.isTTY !== true) return;
    const scanStarts = new Promise<void>((resolve) => (ctx.onScanStart = resolve));
    notice = import('./update/command-notice.js').then(({ startUpdateNotice }) => startUpdateNotice(ctx, scanStarts)).catch(() => undefined);
  });
  await (await notice)?.(exitCode);
  return exitCode;
}

/**
 * Parse the command line and run its command. `noApp` says why the app cannot open, when there is
 * no command; `onStart` gets the name of the command right before it runs.
 */
async function runCommand(
  ctx: CommandContext,
  argv: readonly string[],
  noApp: string | undefined,
  onStart: (command: string) => void,
): Promise<ExitCode> {
  let exitCode: ExitCode = EXIT.ok;
  const program = buildProgram(ctx, (code) => {
    exitCode = code;
  });
  program.hook('preAction', (_program, command) => onStart(command.name()));
  try {
    await program.parseAsync([...argv], { from: 'user' });
    return exitCode;
  } catch (error) {
    if (error instanceof CommanderError) {
      // Without a command where the app cannot open, the plain help above is the output.
      if (noApp !== undefined) ctx.print.info(plainFallbackHint(noApp));
      // For a word that is like a command, the parser has named that one.
      if (error.code === 'commander.unknownCommand' && !error.message.includes('(Did you mean ')) ctx.print.info(SCAN_HINT);
      // Help and --version end with code 0; every parsing error is a usage error.
      return error.exitCode === 0 ? EXIT.ok : EXIT.usage;
    }
    const failure = error instanceof HunterkaiError ? error : asHunterkaiError(error);
    const lines = failure.message.split('\n').map((line) => escapeLine(line, 4000));
    ctx.print.error(lines.join('\n  '));
    if (failure instanceof UsageError) ctx.print.info('(run with --help for usage)');
    return failure.exitCode;
  }
}
