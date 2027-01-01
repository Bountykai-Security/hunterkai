/**
 * `hunterkai history`: list and delete the conversations the chat keeps per repository in your
 * state directory (outside every scanned tree).
 *
 * `history delete` names exactly what would go, asks first (`--yes` skips the question), and says
 * exactly what was deleted. It deletes conversation files only: scan results, fix backups,
 * remembered fix consents and settings stay.
 *
 * @module
 */

import path from 'node:path';

import { listChatHistories, removeChatHistories, type StoredHistory } from '../chat/history.js';
import { deletionQuestionLines, deletionResultLines, listConversationLines } from '../chat/history-report.js';
import { EXIT, UsageError, type ExitCode } from '../errors.js';
import { show, type InStream } from '../io.js';
import { canonicalPath } from '../paths.js';
import type { CommandContext } from './context.js';

/** Options of `history` and `history delete`. */
export interface HistoryOptions {
  /** Every repository's conversation, not just one. */
  all?: boolean;
  /** `delete` only: do not ask. */
  yes?: boolean;
}

/** Longest answer read to a question. */
const MAX_ANSWER_BYTES = 256;

/** Read one line from `stdin`: `undefined` when it ends first. Leaves the stream paused. */
export function readAnswerLine(stdin: InStream): Promise<string | undefined> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let total = 0;
    const finish = (value: string | undefined): void => {
      stdin.removeListener('data', onData);
      stdin.removeListener('end', onEnd);
      stdin.removeListener('error', onEnd);
      stdin.removeListener('close', onEnd);
      stdin.pause();
      resolve(value);
    };
    const text = (): string => Buffer.concat(chunks).toString('utf8');
    const onData = (chunk: Buffer | string): void => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      chunks.push(buf);
      total += buf.length;
      if (buf.includes(0x0a) || total > MAX_ANSWER_BYTES) finish(text().split(/\r?\n/, 1)[0] ?? '');
    };
    const onEnd = (): void => finish(total === 0 ? undefined : (text().split(/\r?\n/, 1)[0] ?? ''));
    stdin.on('data', onData);
    stdin.on('end', onEnd);
    stdin.on('error', onEnd);
    stdin.on('close', onEnd);
    stdin.resume();
  });
}

/** True for "y" or "yes" in any case; everything else, empty included, is no. */
export function isYes(answer: string): boolean {
  return /^(y|yes)$/i.test(answer.trim());
}

/** Ask a question that only `y` or `yes` answers with yes. No answer at all is a usage error. */
export async function ask(ctx: CommandContext, question: string): Promise<boolean> {
  ctx.io.stderr.write(`${question} [y/N] `);
  const answer = await readAnswerLine(ctx.io.stdin);
  if (answer === undefined) {
    ctx.io.stderr.write('\n');
    throw new UsageError('no answer was read');
  }
  return isYes(answer);
}

function selection(ctx: CommandContext, pathArg: string | undefined, options: HistoryOptions): { root?: string; platform: NodeJS.Platform } {
  const platform = ctx.io.platform;
  if (options.all) {
    if (pathArg !== undefined) throw new UsageError('give a path or --all, not both');
    return { platform };
  }
  // The key of a stored conversation is its repository's canonical path, so the directory may
  // be gone by now: its conversation can still be listed and deleted.
  return { root: canonicalPath(path.resolve(ctx.io.cwd, pathArg ?? '.')), platform };
}

/** `history [path]`: what is stored. */
export async function historyListCommand(ctx: CommandContext, pathArg: string | undefined, options: HistoryOptions): Promise<ExitCode> {
  const choice = selection(ctx, pathArg, options);
  const entries = await listChatHistories(ctx.dirs().state, choice);
  if (entries.length === 0) {
    ctx.print.line(choice.root === undefined ? 'no conversation is stored' : `no conversation is stored for ${show(choice.root)}`);
    return EXIT.ok;
  }
  ctx.print.line(`${entries.length} stored conversation${entries.length === 1 ? '' : 's'}:`);
  for (const line of listConversationLines(entries, show)) ctx.print.line(line);
  ctx.print.line('Delete with: hunterkai history delete [path] [--all]');
  return EXIT.ok;
}

/**
 * `history delete [path]`: ask, then delete exactly the files that were named, then say what was
 * deleted.
 */
export async function historyDeleteCommand(ctx: CommandContext, pathArg: string | undefined, options: HistoryOptions): Promise<ExitCode> {
  const choice = selection(ctx, pathArg, options);
  const stateDir = ctx.dirs().state;
  const entries: StoredHistory[] = await listChatHistories(stateDir, choice);
  if (entries.length === 0) {
    ctx.print.line(
      choice.root === undefined
        ? 'no conversation is stored; nothing was deleted'
        : `no conversation is stored for ${show(choice.root)}; nothing was deleted`,
    );
    return EXIT.ok;
  }
  if (options.yes !== true) {
    for (const line of deletionQuestionLines(entries, choice.root === undefined ? 'all' : 'folder', show)) ctx.print.info(line);
    ctx.io.stderr.write('Delete? [y/N] ');
    const answer = await readAnswerLine(ctx.io.stdin);
    if (answer === undefined) {
      ctx.io.stderr.write('\n');
      throw new UsageError('no answer was read from standard input, so nothing was deleted; pass --yes to delete without being asked');
    }
    if (!isYes(answer)) {
      ctx.print.line('not deleted; nothing was changed');
      return EXIT.ok;
    }
  }
  const result = await removeChatHistories(stateDir, entries);
  for (const line of deletionResultLines(result, show)) ctx.print.line(line);
  return result.failed.length > 0 ? EXIT.failure : EXIT.ok;
}
