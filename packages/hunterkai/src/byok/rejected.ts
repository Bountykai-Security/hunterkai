/**
 * The rejected-answer store: model answers a BYOK run could not use, kept for the user alone.
 *
 * An answer the reader rejected (not exactly one JSON object, atoms that do not fit, an answer cut
 * at the output limit) or the engine refused is written to
 * `<state>/byok/rejected-answers/<repository key>/<scan id>.jsonl`, one JSON line per answer:
 *
 * - secrets masked as everywhere else (registered keys and key-shaped strings);
 * - at most [`MAX_KEPT_ANSWER_BYTES`] of each answer, and at most [`MAX_REJECTED_FILE_BYTES`] per
 *   scan (a last line counts the answers left out);
 * - in a directory only the user can open (0700) and a file only the user can read (0600);
 * - the newest [`MAX_KEPT_SCANS`] scans of each repository are kept.
 *
 * Nothing in this store is printed, sent to a provider or the engine, or put in a report: the
 * terminal says only how many answers were kept, and where.
 *
 * @module
 */

import { createHash } from 'node:crypto';
import { readdir, rm, stat } from 'node:fs/promises';
import path from 'node:path';

import { repositoryKey } from '../chat/history.js';
import { writeFileAtomic } from '../file-system.js';
import { redactor } from '../redact.js';
import type { JudgeRoleName } from './receipt.js';

/** Bytes of one answer kept at most (the reader reads no longer answer either). */
export const MAX_KEPT_ANSWER_BYTES = 64 * 1024;
/** Bytes of one scan's file at most; later answers are counted, not kept. */
export const MAX_REJECTED_FILE_BYTES = 1024 * 1024;
/** Scans of one repository whose rejected answers are kept. */
export const MAX_KEPT_SCANS = 20;
/** Bytes read past the kept part before masking, so a secret at the cut is masked whole. */
const MASK_MARGIN_BYTES = 4 * 1024;
/** Format version of a stored line. */
const REJECTED_ANSWER_VERSION = 1;

/** One answer a BYOK run could not use. */
export interface RejectedAnswer {
  /** The finding's display id. */
  id: string;
  role: JudgeRoleName;
  /** The first answer of the role, or the hunter's answer to the follow-up turn. */
  turn: 'first' | 'follow-up';
  /** Why it was not used, in HunterKai's words. */
  reason: string;
  /** The provider's stop reason, when it gave one. */
  stopReason: string | null;
  /** The answer as the model wrote it, or the atoms as submitted when the engine refused them. */
  text: string;
}

/** The directory of one repository's rejected answers. */
export function rejectedAnswersDir(stateDir: string, root: string, platform: NodeJS.Platform): string {
  return path.join(stateDir, 'byok', 'rejected-answers', repositoryKey(root, platform));
}

/** A scan id as a file name: kept when it is a plain id, hashed otherwise. */
function scanFileName(scanId: string): string {
  const name = /^[A-Za-z0-9][A-Za-z0-9-]{0,127}$/.test(scanId)
    ? scanId
    : `scan-${createHash('sha256').update(scanId, 'utf8').digest('hex').slice(0, 32)}`;
  return `${name}.jsonl`;
}

/** At most `max` bytes of `text` as UTF-8, never splitting a character. */
function cutBytes(text: string, max: number): { text: string; cut: boolean } {
  const bytes = Buffer.from(text, 'utf8');
  if (bytes.length <= max) return { text, cut: false };
  let end = max;
  // Step back over continuation bytes (10xxxxxx) so the cut falls between characters.
  while (end > 0 && ((bytes[end] ?? 0) & 0xc0) === 0x80) end -= 1;
  return { text: bytes.subarray(0, end).toString('utf8'), cut: true };
}

/** Keeps a scan's rejected answers in memory and writes them once, at the end of the run. */
export class RejectedAnswerStore {
  private readonly lines: string[] = [];
  private bytes = 0;
  private omitted = 0;
  private readonly dir: string;
  private readonly file: string;

  constructor(options: { stateDir: string; root: string; platform: NodeJS.Platform; scanId: string }) {
    this.dir = rejectedAnswersDir(options.stateDir, options.root, options.platform);
    this.file = path.join(this.dir, scanFileName(options.scanId));
  }

  /** Answers kept so far. */
  get count(): number {
    return this.lines.length;
  }

  /** The directory the answers are written to. */
  get directory(): string {
    return this.dir;
  }

  /** Keep one answer: masked, cut, and within the file's cap (beyond it, only counted). */
  add(answer: RejectedAnswer): void {
    const near = cutBytes(answer.text, MAX_KEPT_ANSWER_BYTES + MASK_MARGIN_BYTES);
    const kept = cutBytes(redactor.redact(near.text), MAX_KEPT_ANSWER_BYTES);
    const line = `${JSON.stringify({
      version: REJECTED_ANSWER_VERSION,
      id: redactor.redact(answer.id),
      role: answer.role,
      turn: answer.turn,
      reason: redactor.redact(answer.reason),
      stop_reason: answer.stopReason === null ? null : redactor.redact(answer.stopReason),
      bytes: Buffer.byteLength(answer.text, 'utf8'),
      cut: near.cut || kept.cut,
      text: kept.text,
    })}\n`;
    const size = Buffer.byteLength(line, 'utf8');
    if (this.bytes + size > MAX_REJECTED_FILE_BYTES) {
      this.omitted += 1;
      return;
    }
    this.lines.push(line);
    this.bytes += size;
  }

  /**
   * Write the scan's file (0600, directory 0700) and keep only the newest scans of the repository.
   * Returns the file's path, or `undefined` when there was nothing to keep.
   */
  async save(): Promise<string | undefined> {
    if (this.lines.length === 0 && this.omitted === 0) return undefined;
    const tail = this.omitted > 0 ? [`${JSON.stringify({ version: REJECTED_ANSWER_VERSION, omitted: this.omitted })}\n`] : [];
    await writeFileAtomic(this.file, [...this.lines, ...tail].join(''), { mode: 0o600, dirMode: 0o700 });
    await pruneRejectedAnswers(this.dir, MAX_KEPT_SCANS);
    return this.file;
  }
}

/** Remove all but the `keep` newest scan files of one repository's directory. */
export async function pruneRejectedAnswers(dir: string, keep: number): Promise<void> {
  const entries = await readdir(dir, { withFileTypes: true });
  const files: Array<{ name: string; mtime: number }> = [];
  for (const entry of entries) {
    if (!entry.isFile() || !/^[A-Za-z0-9-]+\.jsonl$/.test(entry.name)) continue;
    const info = await stat(path.join(dir, entry.name)).catch(() => undefined);
    if (info) files.push({ name: entry.name, mtime: info.mtimeMs });
  }
  files.sort((a, b) => b.mtime - a.mtime || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const stale of files.slice(keep)) await rm(path.join(dir, stale.name), { force: true });
}
