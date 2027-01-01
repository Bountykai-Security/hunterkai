/**
 * `hunterkai init [path]`: ask coding agents to check their changes before they push them.
 *
 * It writes one rule, a constant of HunterKai (`agent-rule/text.ts`), to where agents read their rules:
 * into a project, or with `--all-projects` into the person's own folders of the agents. Before anything
 * is written it shows every place and the whole text, and asks once. `--yes` answers for a script or an
 * agent, `--dry-run` only shows, and `--remove` takes out what HunterKai wrote.
 *
 * What stands in a file of the person besides the rule stays as it is, and nothing is written through a
 * link (`agent-rule/files.ts`). Lines between the marks of the rule that HunterKai did not write go only
 * after a person was told and agreed, so not with `--yes`. A place that HunterKai leaves alone is named
 * with the reason, and the text is there for pasting. The rule asks an agent and cannot make it do
 * anything, and HunterKai says so. It changes no setting and no permission of an agent.
 *
 * @module
 */

import { homedir } from 'node:os';

import { carryOut, hiddenFromCodex, personalFiles, planChange, projectFiles, takesUnknownLines, type PersonalFiles, type RuleChange, type RuleFile } from '../agent-rule/files.js';
import { agentRule, type RuleReach } from '../agent-rule/text.js';
import { repositoryAround } from '../engine/git.js';
import { EXIT, UsageError, type ExitCode } from '../errors.js';
import { passingCopy } from '../install-location.js';
import { show } from '../io.js';
import { AGENT_HOSTS } from '../onboarding/agent-install.js';
import { canonicalPath, samePath } from '../paths.js';
import { resolveDirectory, type CommandContext } from './context.js';
import { hasTerminal } from './dismiss.js';
import { ask } from './history.js';
import { displayCommand } from './host.js';
import { cliEntryPath } from './mcp.js';
import type { McpHost } from './option-choices.js';

/** Options of `init`. */
export interface InitOptions {
  /** Only for this agent. */
  host?: McpHost;
  /** For all projects of the person, not for one. */
  allProjects?: boolean;
  /** Do not ask. */
  yes?: boolean;
  /** Only show what would be done. */
  dryRun?: boolean;
  /** Take the rule out again. */
  remove?: boolean;
}

/** A file and what becomes of it. */
export interface Step {
  readonly file: RuleFile;
  readonly change: RuleChange;
}

/** What is asked for, and where. */
interface Request {
  readonly reach: RuleReach;
  /** The project, as its real path; absent when the rule counts for all projects. */
  readonly root?: string;
  readonly files: PersonalFiles;
  /** Cursor keeps the rules for all projects in its app, so a person has to paste this one. */
  readonly paste: boolean;
  readonly remove: boolean;
  /** Commands of HunterKai for the same places, ready to print. */
  readonly command: (...options: string[]) => string;
}

const CURSOR = agentName('cursor');

function agentName(host: McpHost): string {
  return AGENT_HOSTS.find(({ id }) => id === host)?.name ?? host;
}

/** Who reads a file, for a sentence. */
function readers({ hosts }: RuleFile): string {
  const names = hosts.map(agentName);
  return names.length === 1 ? names.join() : `${names.join(', ')} and other agents`;
}

/** A change that is left to do. */
export type OpenChange = Exclude<RuleChange, { kind: 'none' | 'refuse' }>;

/** True when something is left to do with a file. */
export function isOpenChange(change: RuleChange): change is OpenChange {
  return change.kind !== 'none' && change.kind !== 'refuse';
}

/** What would become of a file, going on from its name, without a full stop. */
export function wouldBecome(change: OpenChange): string {
  const readFirst = 'HunterKai does not know all lines between the marks, so read them first';
  switch (change.kind) {
    case 'create':
      return 'a new file';
    case 'add':
      return 'a section at the end of your file, and the rest stays as it is';
    case 'replace':
      return change.unknownLines
        ? `this text takes the place of all lines between HunterKai's marks, and the rest stays as it is. ${readFirst}`
        : 'this text takes the place of the one HunterKai wrote before, and the rest stays as it is';
    case 'take-out':
      return change.unknownLines ? `all lines between HunterKai's marks go, and the rest stays as it is. ${readFirst}` : "HunterKai's section goes, and the rest stays as it is";
    case 'delete':
      return change.unknownLines ? `the file goes, because nothing stands outside HunterKai's marks. ${readFirst}` : 'the file goes, because nothing else is in it';
  }
}

/** `--yes` answers without having read them, so lines that HunterKai does not know stay. */
const NOT_WITH_YES: RuleChange = { kind: 'refuse', why: "has lines between HunterKai's marks that HunterKai does not know. Read them, then run the command without --yes" };

/** What was done with a file, or why it stays as it is. */
export function outcome({ file, change }: Step, remove: boolean): string {
  const name = show(file.name);
  const rest = 'The rest of the file is as it was.';
  switch (change.kind) {
    case 'create':
      return `Wrote ${name}.`;
    case 'add':
      return `Added the rule to ${name}. ${rest}`;
    case 'replace':
      return `Put the rule of this version into ${name}${change.unknownLines ? ", in the place of all lines between HunterKai's marks" : ''}. ${rest}`;
    case 'take-out':
      return `Took ${change.unknownLines ? "all lines between HunterKai's marks" : 'the rule'} out of ${name}. ${rest}`;
    case 'delete':
      return `Deleted ${name}${change.unknownLines ? ", with all lines between HunterKai's marks" : ''}. Nothing else was in it.`;
    case 'none':
      return remove ? `There is no rule of HunterKai in ${name}.` : `The rule is in ${name} already.`;
    case 'refuse':
      return `${name} stays as it is: it ${show(change.why)}.`;
  }
}

/** The home folder of the person, as its real path. */
export function homeFolder(ctx: CommandContext): string {
  return canonicalPath(ctx.deps.home ?? homedir());
}

/** Find out what is asked for, and refuse what does not go together. */
async function requestOf(ctx: CommandContext, pathArg: string | undefined, options: InitOptions): Promise<Request> {
  const { platform, env } = ctx.io;
  const { host } = options;
  const home = homeFolder(ctx);
  const allProjects = options.allProjects === true;
  const command = (...more: string[]): string =>
    show(displayCommand('hunterkai', ['init', ...(pathArg === undefined ? [] : [pathArg]), ...(allProjects ? ['--all-projects'] : []), ...(host === undefined ? [] : ['--host', host]), ...more], platform));
  const common = { remove: options.remove === true, command };
  if (allProjects) {
    if (pathArg !== undefined) throw new UsageError('--all-projects counts for every project, so it takes no folder');
    return { ...common, reach: 'all-projects', files: await personalFiles(home, env, platform, host), paste: host === undefined || host === 'cursor' };
  }
  const root = await resolveDirectory(pathArg ?? '.', ctx);
  if (samePath(root, home, platform)) {
    throw new UsageError('this is your home folder, and no project. For a rule that counts for all your projects, run: hunterkai init --all-projects');
  }
  return { ...common, reach: 'project', root, files: { files: projectFiles(root, host), absent: [] }, paste: false };
}

/** What a person should know before they say yes: where the rule would have no effect. */
async function warnings(ctx: CommandContext, { root }: Request, steps: readonly Step[]): Promise<string[]> {
  const { platform } = ctx.io;
  const lines: string[] = [];
  for (const { file, change } of steps) if (change.kind !== 'refuse') lines.push(...(await hiddenFromCodex(file, change)).map(show));
  if (root !== undefined) {
    const top = repositoryAround(root, platform);
    if (top === undefined) lines.push('This folder is in no Git repository, and `hunterkai check` compares with Git. The rule helps once the folder is in one.');
    // A home folder that is a repository holds the settings of a person, and no rule belongs there.
    else if (!samePath(top, root, platform) && !samePath(top, homeFolder(ctx), platform)) {
      lines.push(`This folder is a part of the repository ${show(top)}. An agent that you start at the top of it may not read a rule in here. For the whole repository, run: ${show(displayCommand('hunterkai', ['init', top], platform))}`);
    }
  }
  if (passingCopy(cliEntryPath(), platform) !== undefined) {
    lines.push('HunterKai is not installed for you: this copy belongs to a project, or lies in the cache of npx. So your agent may not find the command `hunterkai`. Install it with: npm install -g hunterkai');
  }
  return lines;
}

/** Show what would be done, with the whole text when there is something to write or to paste. */
async function showPlan(ctx: CommandContext, request: Request, steps: readonly Step[], section: string): Promise<void> {
  const { reach, root, files, paste, remove } = request;
  const say = (line = ''): void => ctx.print.out(`${line}\n`);
  const where = root === undefined ? 'for all your projects' : `in ${show(root)}`;
  const todo = steps.flatMap(({ file, change }) => (isOpenChange(change) ? [{ file, change }] : []));
  if (todo.length > 0) {
    say(remove ? `HunterKai would take its rule for coding agents out again, ${where}:` : `HunterKai would write a rule for coding agents, ${where}:`);
    say();
    for (const { file, change } of todo) say(`  ${show(file.name)}: ${wouldBecome(change)}${remove ? '' : `. For ${readers(file)}`}.`);
    say();
  }
  const pasted = remove ? 'If you pasted the rule there, take it out yourself.' : 'To have the rule there, paste the text below into it yourself.';
  const left = steps.filter(({ change }) => !isOpenChange(change));
  for (const step of left) say(step.change.kind === 'refuse' ? `${outcome(step, remove)} ${pasted}` : outcome(step, remove));
  for (const { host, folder } of files.absent) say(`There is no folder ${show(folder)}, so HunterKai has nothing to ${remove ? 'take out' : 'write'} for ${agentName(host)}.`);
  const hasText = !remove && (todo.length > 0 || left.some(({ change }) => change.kind === 'refuse') || files.absent.length > 0 || (paste && files.files.length === 0));
  if (paste) {
    const paste = hasText ? 'and paste the text below there' : 'and paste the text that `hunterkai init --all-projects --host cursor` shows';
    say(
      remove
        ? `${CURSOR} keeps such a rule in its app. If you pasted it there, remove it under Customize, Rules.`
        : `${CURSOR} keeps rules for all projects in its app, not in a file. Open Customize, then Rules, ${paste}.`,
    );
  }
  if (remove) return;
  for (const line of await warnings(ctx, request, steps)) say(line);
  if (!hasText) return;
  say(`The rule asks an agent to check what it changed before it pushes. This is the whole text${reach === 'project' ? '' : ', the same for every agent'}:`);
  say();
  ctx.print.data(`${section}\n`);
  say();
}

/** Run `init`. */
export async function initCommand(ctx: CommandContext, pathArg: string | undefined, options: InitOptions): Promise<ExitCode> {
  const { platform } = ctx.io;
  const request = await requestOf(ctx, pathArg, options);
  const { reach, files, paste, remove, command } = request;
  const section = agentRule(reach);
  const goal = remove ? undefined : section;
  const steps: Step[] = [];
  for (const file of files.files) {
    const change = await planChange(file, goal, platform);
    steps.push({ file, change: options.yes === true && takesUnknownLines(change) ? NOT_WITH_YES : change });
  }
  await showPlan(ctx, request, steps, section);

  const say = (line: string): void => ctx.print.out(`${line}\n`);
  const isRefused = ({ change }: Step): boolean => change.kind === 'refuse';
  // A person who asked for a rule has none when no agent has a place for it.
  const complete = !steps.some(isRefused) && (steps.length > 0 || paste || remove);
  const todo = steps.filter(({ change }) => isOpenChange(change));
  if (todo.length === 0 || options.dryRun === true) {
    say(options.dryRun === true && todo.length > 0 ? 'Nothing was changed: this only shows what would be done.' : 'Nothing was changed.');
    return complete ? EXIT.ok : EXIT.failure;
  }
  if (options.yes !== true) {
    if (!hasTerminal(ctx.io)) {
      const again = remove ? ['--remove'] : [];
      throw new UsageError(
        'HunterKai asks before it changes these files, and there is no terminal to ask in. Nothing was changed. ' +
          (todo.some(({ change }) => takesUnknownLines(change))
            ? `The person who decides has to run this in a terminal: ${command(...again)}`
            : `When the person who decides has agreed, run: ${command(...again, '--yes')}`),
      );
    }
    if (!(await ask(ctx, remove ? 'Take the rule out?' : 'Write the rule?'))) {
      say('Nothing was changed.');
      return EXIT.ok;
    }
  }
  const done: Step[] = [];
  for (const { file, change } of todo) {
    const step = { file, change: await carryOut(file, goal, change, { platform, stateDir: ctx.dirs().state }) };
    done.push(step);
    say(outcome(step, remove));
  }
  if (!remove && done.some((step) => !isRefused(step))) {
    say('Agents read the rule when they start, so start yours again.');
    say('It is a request to the agent. Agents can overlook a rule, so HunterKai cannot promise that every change is checked.');
    if (reach === 'project') say('Commit these files if everybody who works on this project should have the rule.');
    say(`To take the rule out again, run: ${command('--remove')}`);
  }
  return complete && !done.some(isRefused) ? EXIT.ok : EXIT.failure;
}
