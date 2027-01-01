/**
 * `hunterkai handover [path]`: give the findings to a coding agent as a file it can work through,
 * start the agent when asked to (`--to`), and show afterwards what is left (`--check`).
 *
 * The person is asked before the file is written, and asked again before an agent is started.
 * `--yes` answers the first question only: an agent can change code, so starting one is always
 * decided by a person at the terminal. What is written, which program is started and where, is
 * decided in `handover/`; this module asks and reports.
 *
 * The exit code says whether something is left: after `--check` and after an agent, 0 when no
 * finding of the file is found any more and 1 otherwise. A finding HunterKai cannot tell about
 * counts as left, and so does a changed file that the new scan could not analyse in full. Without a
 * comparison it is 3 when a part of the scan failed, whatever the person answered.
 *
 * @module
 */

import { homedir } from 'node:os';

import { findFixNotesDir, fixNoteReader } from '../chat/fix-notes.js';
import type { EngineClient } from '../engine/client.js';
import { EXIT, HunterkaiError, UsageError, errorMessage, type ExitCode } from '../errors.js';
import {
  FIXES_FILE_NAME,
  agentLabel,
  agentRefusal,
  agentSession,
  byHandLine,
  checkHandover,
  comparisonLines,
  findAgent,
  fixesTarget,
  handoverCounts,
  isLastFile,
  lastScan,
  moreThanRead,
  nothingLeft,
  parseFindingIds,
  prepareHandover,
  startAgent,
  startQuestion,
  unknownFileLine,
  writeHandover,
  writeQuestion,
  type FixesTarget,
  type HandoverChoice,
  type HandoverFolder,
  type HandoverMemory,
  type PreparedHandover,
} from '../handover/index.js';
import { show } from '../io.js';
import type { UserConfig } from '../config.js';
import type { Severity } from '../types.js';
import { prepareScanTarget, startEngine, type CommandContext } from './context.js';
import { hasTerminal } from './dismiss.js';
import { ask } from './history.js';
import { displayCommand } from './host.js';
import type { McpHost } from './option-choices.js';
import { ProgressLine } from './scan.js';

/** Options of `handover`. */
export interface HandoverOptions {
  /** Start this agent with the file. */
  to?: McpHost;
  /** Only compare: what became of the findings of the last file. */
  check?: boolean;
  /** Write the file here. */
  output?: string;
  /** Finding ids, separated by commas. */
  ids?: string;
  /** This severity and the ones above it. */
  severity?: Severity;
  /** Write the file without asking. */
  yes?: boolean;
}

/** A folder and how a hand-over treats it. */
interface Target {
  readonly folder: HandoverFolder;
  readonly config: UserConfig;
  readonly memory: HandoverMemory;
}

/** What a dismissal needs besides in a folder nobody trusts. */
const AND_TRUST = 'and trust this folder, because HunterKai ignores dismissals in a folder that is not trusted';

/** Refuse options that do not go together. */
function checkOptions(options: HandoverOptions): void {
  if (options.check === true) {
    const other = (['to', 'output', 'ids', 'severity'] as const).find((name) => options[name] !== undefined);
    if (other !== undefined) throw new UsageError(`--check compares with the last file and takes no --${other}`);
  }
  if (options.ids !== undefined && options.severity !== undefined) {
    throw new UsageError('choose findings with --ids or with --severity, not with both');
  }
  if (options.to !== undefined && options.output !== undefined) {
    throw new UsageError(`--to starts the agent with ${FIXES_FILE_NAME} in the scanned folder, so it takes no --output`);
  }
}

/** Run `work` with an engine for the folder, and stop the engine afterwards. */
async function withEngine<T>(ctx: CommandContext, target: Target, work: (engine: EngineClient, progress: ProgressLine) => Promise<T>): Promise<T> {
  const progress = new ProgressLine(ctx);
  const session = await startEngine(ctx, {
    config: target.config,
    scanRoot: target.folder.root,
    onProgress: (p) => progress.update(p),
  });
  try {
    return await work(session.client, progress);
  } finally {
    progress.clear();
    await session.supervisor.shutdown();
  }
}

/**
 * Scan again, show what became of the findings that were handed over, and say with the exit code
 * whether something is left. Without `written`, they are those of the last file.
 */
async function compareAgain(ctx: CommandContext, target: Target, written?: PreparedHandover): Promise<ExitCode> {
  const again = `scanning again to compare with the findings ${written === undefined ? 'of the last file' : 'that were handed over'}`;
  const checked = await withEngine(ctx, target, (engine) =>
    checkHandover({ engine, version: ctx.pkg.version }, target.memory, target.folder, () => ctx.print.info(again), written),
  );
  const { comparison, listed } = checked;
  const which = written === undefined ? 'of the last file' : `that ${listed === 1 ? 'was' : 'were'} handed over`;
  ctx.print.line(`${listed === 1 ? 'The finding' : `The ${listed} findings`} ${which} (scan ${show(comparison.earlierScanId)}), compared with scan ${show(comparison.laterScanId)}:`);
  for (const line of comparisonLines(comparison)) ctx.print.line(line);
  if ([...comparison.stillFound, ...comparison.cannotTell].some((row) => row.idNow !== undefined && row.finding.disposition === 'open' && row.lessSure !== true)) {
    ctx.print.line(
      'If you read the code and a finding that is left is harmless (a false alarm, or a check that is good enough), mark it with ' +
        `\`hunterkai dismiss <id>\`, with the id it has now${target.folder.trusted ? '' : `, ${AND_TRUST}`}. Until then it is handed over again.`,
    );
  }
  if (checked.otherVersion !== undefined) {
    ctx.print.line(`HunterKai ${checked.otherVersion} made the scan of the file and this is ${ctx.pkg.version}. Their rules can differ, so a finding can come or go for that reason alone.`);
  }
  return nothingLeft(comparison) ? EXIT.ok : EXIT.failOn;
}

/** How the command ends without a comparison: a run that misses findings is no clean one. */
function endOf({ compared }: PreparedHandover): ExitCode {
  return compared.failed.length > 0 ? EXIT.failure : EXIT.ok;
}

/** That there is no open finding, as the beginning of a sentence. */
function noOpenFinding({ severity }: HandoverOptions): string {
  return `HunterKai has no open finding ${severity === undefined ? '' : `of severity ${severity} or above `}`;
}

/** Say that there is nothing to hand over. `last`: the file that stands there is the one HunterKai wrote last. */
function nothingToHandOver(ctx: CommandContext, options: HandoverOptions, prepared: PreparedHandover, file: FixesTarget, last: boolean): ExitCode {
  ctx.print.line(`${noOpenFinding(options)}to hand over, so no file was written.${prepared.compared.complete ? '' : ` ${moreThanRead()}`} That does not mean that the code is secure.`);
  if (last) ctx.print.line(`${show(file.file)} from an earlier hand-over is still there. Delete it when you do not need it any more.`);
  else if (file.replaces) ctx.print.line(unknownFileLine(file));
  return endOf(prepared);
}

/** Start the agent after a second question; then see what it left of the hand-over that was written for it. */
async function handTo(ctx: CommandContext, agent: McpHost, target: Target, written: PreparedHandover): Promise<ExitCode> {
  const { root } = target.folder;
  const { platform } = target.memory;
  const name = agentLabel(agent);
  const byHand = byHandLine(agent, root, platform);
  const program = findAgent(agent, { env: ctx.io.env, platform, root, cwd: ctx.io.cwd, home: ctx.deps.home ?? homedir() });
  if (program === undefined) {
    throw new HunterkaiError(`${name} was not found: there is no such program on your PATH outside this folder. The file is written.\n${byHand}`);
  }
  if (!(await ask(ctx, startQuestion(agent)))) {
    ctx.print.line(byHand);
    return endOf(written);
  }
  const session = await agentSession(agent, { dirs: ctx.dirs(), home: ctx.deps.home ?? homedir() });
  if (session.notice !== undefined) ctx.print.info(session.notice);
  for (const dir of program.leftOut) ctx.print.info(`${show(dir)} lies in this folder, so ${name} does not get it as part of its PATH`);
  ctx.print.info(`starting ${show(program.file)} in ${show(root)}`);
  let end;
  try {
    end = await startAgent(program, session, root, ctx.deps.runInTerminal);
  } catch (error) {
    throw new HunterkaiError(`${name} could not be started: ${errorMessage(error)}. The file is written.\n${byHand}`);
  }
  ctx.print.info(`${name} has ended${end.code === 0 ? '' : end.code === null ? ' by a signal' : ` with status ${end.code}`}`);
  return compareAgain(ctx, target, written);
}

/** Run `handover`. */
export async function handoverCommand(ctx: CommandContext, pathArg: string, options: HandoverOptions): Promise<ExitCode> {
  checkOptions(options);
  const choice: HandoverChoice = {
    ...(options.ids === undefined ? {} : { ids: parseFindingIds(options.ids) }),
    ...(options.severity === undefined ? {} : { severity: options.severity }),
  };
  const { root, trusted, trustedSince, config, policyFile } = await prepareScanTarget(ctx, pathArg, false);
  const target: Target = {
    folder: { root, trusted, ...(trustedSince === undefined ? {} : { trustedSince }), ...(policyFile === undefined ? {} : { policyFile }) },
    config,
    memory: { stateDir: ctx.dirs().state, platform: ctx.io.platform },
  };
  if (options.check === true) return compareAgain(ctx, target);

  const file = await fixesTarget(root, ctx.io.platform, options.output === undefined ? undefined : { output: options.output, cwd: ctx.io.cwd });
  if (options.yes !== true && !hasTerminal(ctx.io)) {
    throw new UsageError('HunterKai asks before it writes this file, and there is no terminal to ask in; pass --yes to write it without being asked. Nothing was written.');
  }
  const prepared = await withEngine(ctx, target, async (engine, progress) => {
    if (options.to !== undefined) {
      const refusal = agentRefusal(ctx.io, target.folder, await lastScan(engine, root));
      if (refusal !== undefined) {
        throw new UsageError(`${agentLabel(options.to)} was not started: ${refusal}. Nothing was written. Without --to, HunterKai only writes the file.`);
      }
    }
    const notes = fixNoteReader(await findFixNotesDir(ctx.pkg.root));
    const made = await prepareHandover({ engine, notes, version: ctx.pkg.version }, target.folder, choice, (why) => ctx.print.info(`${why}, so HunterKai scans it now`));
    progress.clear();
    return made;
  });
  const { scan, handover, compared } = prepared;
  ctx.print.info(scan.made ? `scan ${show(scan.scanId)} is done` : `using the last scan (${show(scan.scanId)}): ${scan.why}`);
  if (compared.failed.length > 0) ctx.print.info('A part of the scan failed, so findings are missing from it.');
  const last = await isLastFile(target.memory, root, file);
  if (handover === undefined) return nothingToHandOver(ctx, options, prepared, file, last);
  if (handover.findings.length === 0) {
    ctx.print.line(
      `${noOpenFinding(options)}that a report lists. That does not mean that the code is secure. The file is only about ${handoverCounts(handover)}: ` +
        'their rules still raise more false alarms than real findings of this kind on ordinary code, so it asks your agent to read the code of each one and to change nothing without a real problem.',
    );
  }
  if (options.yes !== true && !(await ask(ctx, writeQuestion(root, file, last)))) {
    ctx.print.line('not written; nothing was changed');
    if (file.replaces && !last) ctx.print.line(unknownFileLine(file));
    return endOf(prepared);
  }
  await writeHandover({ version: ctx.pkg.version }, target.memory, prepared, file);
  ctx.print.line(`wrote ${show(file.file)}: ${handoverCounts(handover)}`);
  ctx.print.line('Do not commit this file: it lists weaknesses of your code.');
  if (handover.left > 0 || !compared.complete) {
    const left = `${handover.left} more ${handover.left === 1 ? 'is' : 'are'} not in the file`;
    const what = compared.complete ? `${left}.` : handover.left > 0 ? `At least ${left}: ${moreThanRead()}` : moreThanRead();
    ctx.print.line(
      `${what} Run \`hunterkai handover\` again when these are done, or choose others with --ids or --severity. ` +
        `A false alarm stays in the list until you mark it with \`hunterkai dismiss <id>\`${trusted ? '' : ` ${AND_TRUST}`}.`,
    );
  }
  if (options.to !== undefined) return handTo(ctx, options.to, target, prepared);
  const toAgent = options.output === undefined && trusted ? ', or let HunterKai start it: `hunterkai handover --to claude-code` (or codex, cursor)' : '';
  ctx.print.line(`Next: tell your coding agent "Read ${options.output === undefined ? `${FIXES_FILE_NAME} in this folder` : show(file.file)} and follow it."${toAgent}`);
  const check = displayCommand('hunterkai', ['handover', '--check', ...(pathArg === '.' ? [] : [pathArg])], ctx.io.platform);
  ctx.print.line(`Afterwards \`${show(check)}\` shows what is no longer found and what is left.`);
  return endOf(prepared);
}
