/**
 * "Shall this agent check its changes before it pushes, in all your projects?": the question of the
 * setup after an agent was registered.
 *
 * This is `hunterkai init --all-projects --host <host>` for the app: the same rule, the same places and
 * the same care for the files that are there (`agent-rule/files.ts`). Setup shows the place first, and
 * writes only after a yes.
 *
 * @module
 */

import { carryOut, personalFiles, planChange } from '../agent-rule/files.js';
import { agentRule } from '../agent-rule/text.js';
import type { CommandContext } from '../commands/context.js';
import { homeFolder, isOpenChange, outcome, wouldBecome } from '../commands/init.js';
import type { McpHost } from '../commands/option-choices.js';
import { displayLine } from '../tui/sanitize.js';

/** What the setup says about the rule for one agent, and what comes next. */
export interface PushRule {
  /** `ask`: it can be written there; `paste`: this agent keeps such rules in its app; `say`: nothing is left to ask. */
  readonly next: 'ask' | 'paste' | 'say';
  /** Escaped. For `paste`, the rows of the rule. */
  readonly lines: readonly string[];
}

/** The command that does the same for `host`. */
export function pushRuleCommand(host: McpHost): string {
  return `hunterkai init --all-projects --host ${host}`;
}

/** Say where the rule for all projects goes, or, with `write`, write it there and say what was done. */
export async function pushRule(ctx: CommandContext, host: McpHost, write: boolean): Promise<PushRule> {
  const { platform, env } = ctx.io;
  const rule = agentRule('all-projects');
  if (host === 'cursor') return { next: 'paste', lines: rule.split('\n') };
  const say = (...lines: string[]): PushRule => ({ next: 'say', lines: lines.map((line) => displayLine(line, 1000)) });
  const { files, absent } = await personalFiles(homeFolder(ctx), env, platform, host);
  const [file] = files;
  if (file === undefined) return say(...absent.map(({ folder }) => `There is no folder ${folder}, so there is no place for the rule yet. Later, run: ${pushRuleCommand(host)}`));
  const planned = await planChange(file, rule, platform);
  if (!write && isOpenChange(planned)) return { next: 'ask', lines: [displayLine(`${file.name}: ${wouldBecome(planned)}`, 1000)] };
  const change = await carryOut(file, rule, planned, { platform, stateDir: ctx.dirs().state });
  return say(
    outcome({ file, change }, false),
    change.kind === 'refuse'
      ? `To paste the rule there yourself, read it with: ${pushRuleCommand(host)} --dry-run`
      : `Start your agent again, so that it reads the rule. To take it out again, run: ${pushRuleCommand(host)} --remove`,
  );
}
