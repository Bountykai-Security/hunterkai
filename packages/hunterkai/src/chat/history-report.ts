/**
 * The words used when stored conversations are listed or deleted, shared by the `hunterkai history`
 * command and the app's `/history` command so both say the same thing about the same files.
 *
 * Repository paths come from the history files, which are data: every one goes through the
 * caller's `escape` before it is placed in a sentence.
 *
 * @module
 */

import type { RemovedHistories, StoredHistory } from './history.js';

/** Conversations named one by one; the rest are counted. */
export const MAX_NAMED_CONVERSATIONS = 20;

/** What a deletion leaves alone, so nobody has to wonder. */
export const HISTORY_KEPT_NOTE =
  'Only the conversation files are deleted. Scan results, fix backups, remembered fix consents and your settings are not touched.';

/** Escapes untrusted text for the place it is shown. */
export type EscapeText = (text: string) => string;

/** A size in bytes, for people: `812 bytes`, `18.3 KiB`, `2.0 MiB`. */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return 'unknown size';
  if (bytes < 1024) return `${bytes} byte${bytes === 1 ? '' : 's'}`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

/** One line about one stored conversation: whose it is, how many records, how large, and the file. */
export function describeConversation(entry: StoredHistory, escape: EscapeText): string {
  const who = entry.root === undefined ? 'a conversation file that could not be read' : escape(entry.root);
  const records = entry.records === undefined ? 'records not counted' : plural(entry.records, 'record', 'records');
  return `${who}: ${records}, ${formatBytes(entry.bytes)} (file ${escape(entry.file)})`;
}

/** Lines naming the conversations, at most `MAX_NAMED_CONVERSATIONS`, then how many more there are. */
export function listConversationLines(entries: readonly StoredHistory[], escape: EscapeText): string[] {
  const lines = entries.slice(0, MAX_NAMED_CONVERSATIONS).map((entry) => `  ${describeConversation(entry, escape)}`);
  if (entries.length > MAX_NAMED_CONVERSATIONS) lines.push(`  and ${entries.length - MAX_NAMED_CONVERSATIONS} more`);
  return lines;
}

/** The sentence that asks before a deletion, naming what would go. */
export function deletionQuestionLines(entries: readonly StoredHistory[], scope: 'folder' | 'all', escape: EscapeText): string[] {
  const head =
    scope === 'all'
      ? `This deletes ${plural(entries.length, 'stored conversation', 'stored conversations')}, one per repository:`
      : 'This deletes the stored conversation about this repository:';
  return [head, ...listConversationLines(entries, escape), HISTORY_KEPT_NOTE];
}

/** What was deleted, file by file counts, and what could not be. */
export function deletionResultLines(result: RemovedHistories, escape: EscapeText): string[] {
  const lines: string[] = [];
  if (result.removed.length > 0) {
    lines.push(`Deleted ${plural(result.removed.length, 'stored conversation', 'stored conversations')}:`);
    lines.push(...listConversationLines(result.removed, escape));
  } else {
    lines.push('Nothing was deleted.');
  }
  if (result.gone.length > 0) {
    lines.push(`${plural(result.gone.length, 'conversation was', 'conversations were')} already gone.`);
  }
  for (const { entry, message } of result.failed.slice(0, MAX_NAMED_CONVERSATIONS)) {
    lines.push(`Could not delete ${describeConversation(entry, escape)}: ${escape(message)}`);
  }
  if (result.failed.length > MAX_NAMED_CONVERSATIONS) {
    lines.push(`and ${result.failed.length - MAX_NAMED_CONVERSATIONS} more could not be deleted`);
  }
  lines.push(HISTORY_KEPT_NOTE);
  return lines;
}
