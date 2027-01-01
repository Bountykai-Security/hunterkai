/**
 * `hunterkai check [path]`: is there anything new in what I am about to push?
 *
 * It is the diff scan of `scan --diff`, with a base that HunterKai chooses (`check/base.ts`), and an
 * answer that a coding agent can work with (`check/report.ts`). What counts is every difference between
 * the files on disk and the base: commits, staged and unstaged changes, and new files that Git does not
 * know yet but does not ignore. A push sends commits, so a check does not pass while the last commit or
 * the index holds another version of a changed file (`check/unchecked-versions.ts`).
 *
 * Nothing is asked, so it works without a terminal. It never says that there is nothing new when it
 * could not find out: without Git, without a base that can be read, or with a scan in which a stage
 * failed, it ends with status 3 and says why. A branch of which nothing is pushed has no base, and then
 * everything is new.
 *
 * Where nothing differs from what is pushed, a pull request can still be next. Then the whole branch is
 * compared with the main one.
 *
 * Git only reads the history of the repository (`engine/repository-history.ts`), the scan runs none of
 * its code, and nothing is sent anywhere.
 *
 * @module
 */

import { randomUUID } from 'node:crypto';
import { mkdir, rmdir } from 'node:fs/promises';
import path from 'node:path';

import { findFixNotesDir, fixNoteReader } from '../chat/fix-notes.js';
import { chooseBase, type AllNew, type ComparisonBase } from '../check/base.js';
import { findingsOfChange } from '../check/change-findings.js';
import { readHeldFiles } from '../check/held-files.js';
import { scanWhenFree } from '../check/other-scan.js';
import { checkText, exitCodeOf, nothingDiffers, resultLine, type CheckedChange } from '../check/report.js';
import { scannedFiles } from '../check/scanned-files.js';
import { uncheckedVersions } from '../check/unchecked-versions.js';
import { unreadChanges, type UnreadChange } from '../check/unread-changes.js';
import type { EngineClient } from '../engine/client.js';
import { hiddenChangesLine, revisionProblem } from '../engine/diff-scan.js';
import { isRefusal } from '../engine/errors.js';
import { locateGit } from '../engine/git.js';
import { GitFailure, RepositoryRefused, openHistory, type RepositoryHistory } from '../engine/repository-history.js';
import { HunterkaiError, UsageError, errorCode, type ExitCode } from '../errors.js';
import { missedWork } from '../handover/document.js';
import { fixNotes } from '../handover/prepare.js';
import { projectName } from '../handover/quote.js';
import { show } from '../io.js';
import { DEFAULT_SHOWN_TIERS, type ScanResult } from '../types.js';
import { asHunterkaiError, prepareScanTarget, scanFailures, startEngine, type CommandContext, type ScanTarget } from './context.js';
import { displayCommand, quoteArg, trustLine } from './host.js';
import { ProgressLine } from './scan.js';

/** Options of `check`. */
export interface CheckOptions {
  /** Compare with this Git revision. */
  since?: string;
}

/** What a scan was compared with, and where. */
interface Compared {
  /** The folder as the caller named it. */
  readonly pathArg: string;
  readonly root: string;
  readonly base: ComparisonBase | AllNew;
  /** The branch from which nothing differs, when the whole branch is compared for that reason. */
  readonly pushedTo?: string;
  readonly history: RepositoryHistory;
}

/** What to do where `check` has nothing to compare with. */
const FULL_SCAN = '`hunterkai scan` checks the whole folder without Git.';

/** Where the engine begins to repeat what Git said, inside the brackets that end a reason. */
const GIT_SAID = 'git said: ';

/** What Git said, as a quotation: Git repeats what stands in the files of a repository. */
function gitSaid(words: string): string {
  return `Git said: ${projectName(words)}`;
}

/** A reason that the engine gives, with Git's words in it as a quotation. */
function engineReason(reason: string): string {
  const at = reason.indexOf(GIT_SAID);
  if (at < 0) return show(reason);
  const words = reason.slice(at + GIT_SAID.length);
  return `${show(reason.slice(0, at))}${gitSaid(words.replace(/\)$/, ''))}${words.endsWith(')') ? ')' : ''}`;
}

/** The repository around the folder, for reading its history. Fails with what a person can do about it. */
async function historyOf(ctx: CommandContext, { root, trusted }: ScanTarget): Promise<{ history: RepositoryHistory; program: string }> {
  const { env, platform } = ctx.io;
  const program = await locateGit(env, platform, root);
  if (program === undefined) {
    throw new HunterkaiError(`\`hunterkai check\` compares with Git, and there is no Git on your PATH outside this project. ${FULL_SCAN}`);
  }
  try {
    const history = await openHistory({ program, root, trusted, env, platform });
    if (history === undefined) throw new HunterkaiError(`\`hunterkai check\` compares with Git, and this folder is in no Git repository. ${FULL_SCAN}`);
    return { history, program };
  } catch (error) {
    if (!(error instanceof RepositoryRefused)) throw error;
    throw new HunterkaiError(
      `HunterKai did not start Git here, because ${error.message}. In a folder that you have not marked as trusted, it reads only a repository that is complete in itself. ` +
        `If you trust this folder, run this yourself in your own terminal, and check again:\n${trustLine(root, platform)}`,
    );
  }
}

/** Why nothing was checked, in words for people. */
function failureOf(error: unknown): HunterkaiError {
  if (!(error instanceof GitFailure)) return asHunterkaiError(error);
  const why = error.said === undefined ? show(error.message) : gitSaid(error.said);
  return new HunterkaiError(`Git cannot read this repository, so HunterKai cannot say what is new (${why}). ${FULL_SCAN}`);
}

/** Run `check`. Returns the exit code: 1 when there is a finding that a report lists by default, or when a push would send what was not checked. */
export async function checkCommand(ctx: CommandContext, pathArg: string, options: CheckOptions): Promise<ExitCode> {
  const problem = options.since === undefined ? undefined : revisionProblem(options.since);
  if (problem !== undefined) throw new UsageError(`--since: ${problem}`);
  try {
    return await checkFolder(ctx, pathArg, await prepareScanTarget(ctx, pathArg, false), options.since);
  } catch (error) {
    const failure = failureOf(error);
    if (failure instanceof UsageError) throw failure;
    // An answer that is not there ends like one that is, with a line that says how the check ended.
    throw new HunterkaiError(`${failure.message}\n${resultLine('not checked', failure.exitCode)}`, failure.exitCode, { cause: error });
  }
}

/** What to say of a file that Git may hold in another version, when nobody can tell. */
const ONLY_ON_DISK = 'read on disk only. HunterKai cannot tell whether the last commit holds the same';

/** A folder that HunterKai could not look into, as a sentence. */
function closedSentence({ path: folder, why }: UnreadChange): string {
  return `HunterKai could not look into ${folder === '' ? 'a part of this folder' : projectName(folder)}: ${why}.`;
}

/** What a scan of the change found and did not find. */
async function readChange(ctx: CommandContext, client: EngineClient, result: ScanResult, compared: Compared): Promise<CheckedChange> {
  const { pathArg, root, base, pushedTo, history } = compared;
  const { scan_id: scanId, summary } = result;
  const since = typeof base === 'string' ? undefined : base.commit;
  const { platform } = ctx.io;
  const { diff } = summary;
  const inGit = await readHeldFiles(history, root, base);
  const { ledger, rows, ignored, changed, code } = await scannedFiles(client, result, history, root, inGit);
  const found = await findingsOfChange(client, scanId, ignored);
  const unread = await unreadChanges(rows, ledger.skipped_dirs, root, inGit, diff?.skipped_changes);
  const versions = await uncheckedVersions(rows, root, history, inGit);
  const untold = versions.untold.map((file) => ({ path: file, why: ONLY_ON_DISK }));
  const failures = [...scanFailures(summary), ...unread.closed.map(closedSentence)];
  const hidden = diff === undefined ? undefined : hiddenChangesLine(diff, projectName);

  const inside = path.relative(history.top, root);
  const folder = pathArg === '.' ? [] : [pathArg];
  const scanCommand = (...args: string[]): string =>
    show(displayCommand('hunterkai', ['scan', ...folder, ...(since === undefined ? [] : ['--diff', since.slice(0, 12)]), ...args], platform));
  return {
    base,
    ...(pushedTo === undefined ? {} : { pushedTo }),
    ...(inside === '' ? {} : { part: projectName(inside.split(path.sep).join('/')) }),
    changed,
    code,
    ...found,
    notes: await fixNotes([...found.findings, ...found.undecided, ...found.held], fixNoteReader(await findFixNotesDir(ctx.pkg.root))),
    unread: { ...unread, files: [...unread.files, ...untold] },
    failures,
    missed: missedWork(ledger),
    ...(hidden === undefined ? {} : { hidden }),
    otherVersions: versions.files,
    explain: `hunterkai explain <id>${folder.map((name) => ` --path ${show(quoteArg(name, platform))}`).join('')}`,
    listAll: scanCommand('--show', DEFAULT_SHOWN_TIERS.join(',')),
    listCounted: scanCommand('--show', 'all', '--include-tests'),
  };
}

/**
 * What stopped a scan. An agent often runs commands in a sandbox that can write only in the project, and
 * HunterKai keeps its scans elsewhere. The engine then names a file that it could not open, which tells
 * nobody what to do.
 */
async function reasonOf(failure: unknown, stateDir: string): Promise<unknown> {
  const folder = path.join(stateDir, `write-test-${randomUUID()}`);
  try {
    await mkdir(folder, { recursive: true, mode: 0o700 });
    await rmdir(folder);
    return failure;
  } catch (error) {
    if (!isRefusal(error) && errorCode(error) !== 'EROFS') return failure;
    return new HunterkaiError(
      `HunterKai cannot write to its state directory ${show(stateDir)}, where it keeps its scans, so nothing was checked. ` +
        'If a coding agent ran this in a sandbox, let this command run outside the sandbox. Otherwise see who owns that directory, or name another one in HUNTERKAI_STATE_DIR.',
    );
  }
}

async function checkFolder(ctx: CommandContext, pathArg: string, target: ScanTarget, since: string | undefined): Promise<ExitCode> {
  const { root, trusted, policyFile } = target;
  const { history, program } = await historyOf(ctx, target);
  const base = await chooseBase(history, since);

  const progress = new ProgressLine(ctx);
  const { client, supervisor } = await startEngine(ctx, { config: target.config, scanRoot: root, onProgress: (p) => progress.update(p) });
  const compare = async (against: ComparisonBase | AllNew, pushedTo?: string): Promise<CheckedChange> => {
    const diff = typeof against === 'string' ? {} : { diff: { base: against.commit, git: program } };
    const config = { mode: 'offline', trusted, ...(policyFile === undefined ? {} : { policy_file: policyFile }) } as const;
    const result = await scanWhenFree(
      () => client.scan({ root, config, ...diff }),
      () => ctx.print.sentence('Another scan of this folder is running. Waiting for it, for half a minute at most.'),
    ).catch(async (error: unknown) => {
      throw await reasonOf(error, ctx.dirs().state);
    });
    progress.clear();
    const { summary } = result;
    if (typeof against !== 'string' && summary.diff?.state !== 'applied') {
      throw new HunterkaiError(`HunterKai could not read what changed, so it cannot say what is new: ${engineReason(summary.diff?.reason ?? 'the engine is older than this command')}. ${FULL_SCAN}`);
    }
    return readChange(ctx, client, result, { pathArg, root, base: against, ...(pushedTo === undefined ? {} : { pushedTo }), history });
  };
  try {
    let change = await compare(base);
    if (typeof base !== 'string' && typeof base.wholeBranch === 'object' && nothingDiffers(change)) change = await compare(base.wholeBranch, base.name);
    ctx.print.out(checkText(change));
    return exitCodeOf(change);
  } finally {
    progress.clear();
    await supervisor.shutdown();
  }
}
