/**
 * Conversation history, kept per repository in the user's state directory, outside every
 * scanned tree.
 *
 * A file holds the records of one repository: user messages, the model's answers and tool calls,
 * tool results, AI notes and short fix events. It is capped by records and by bytes (the oldest
 * user turns go first), written atomically and readable by the user only. Every string is passed
 * through the redactor before it is stored, so a key never reaches the disk. The file name is a
 * digest of the repository path; `deleteChatHistory` removes one repository's history or all, and
 * `listChatHistories` with `removeChatHistories` show what exists and remove exactly that.
 *
 * @module
 */

import { createHash } from 'node:crypto';
import { lstat, readdir, rm } from 'node:fs/promises';
import path from 'node:path';

import { z } from 'zod';

import { errorCode, errorMessage } from '../errors.js';
import { readJsonFileBounded, writeJsonAtomic } from '../file-system.js';
import { redactor } from '../redact.js';
import type { AssistantPart, ChatMessage, ToolResultPart } from './messages.js';

/** Version of the history file format. */
export const HISTORY_VERSION = 1;

/** Caps of one repository's history. */
export interface HistoryLimits {
  /** Records kept. */
  readonly maxRecords: number;
  /** Serialized size kept, in bytes. */
  readonly maxBytes: number;
}

/** Default caps: 400 records, 2 MiB. */
export const DEFAULT_HISTORY_LIMITS: HistoryLimits = { maxRecords: 400, maxBytes: 2 * 1024 * 1024 };

/** Largest history file read (larger files are not loaded). */
const MAX_FILE_BYTES = 8 * 1024 * 1024;
/** Longest stored text of one field. */
const MAX_FIELD_CHARS = 256 * 1024;

const TextPartSchema = z.strictObject({ type: z.literal('text'), text: z.string().max(MAX_FIELD_CHARS) });
const ToolCallSchema = z.strictObject({
  type: z.literal('tool_call'),
  id: z.string().min(1).max(128),
  name: z.string().max(256),
  input: z.record(z.string(), z.unknown()),
});
const ToolResultSchema = z.strictObject({
  type: z.literal('tool_result'),
  id: z.string().min(1).max(128),
  content: z.string().max(MAX_FIELD_CHARS),
  isError: z.boolean(),
});

const RecordSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('user'), at: z.string().max(64), text: z.string().max(MAX_FIELD_CHARS) }),
  z.strictObject({
    kind: z.literal('assistant'),
    at: z.string().max(64),
    parts: z.array(z.union([TextPartSchema, ToolCallSchema])).max(256),
  }),
  z.strictObject({ kind: z.literal('tool_results'), at: z.string().max(64), results: z.array(ToolResultSchema).max(256) }),
  z.strictObject({
    kind: z.literal('note'),
    at: z.string().max(64),
    source: z.string().max(64),
    title: z.string().max(1024),
    text: z.string().max(MAX_FIELD_CHARS),
  }),
  z.strictObject({ kind: z.literal('event'), at: z.string().max(64), text: z.string().max(MAX_FIELD_CHARS) }),
]);

const HistoryFileSchema = z.strictObject({
  version: z.literal(HISTORY_VERSION),
  root: z.string().max(4096),
  records: z.array(RecordSchema).max(100_000),
});

/** One stored record. */
export type HistoryRecord = z.infer<typeof RecordSchema>;

/** The directory that holds every history file. */
export function historyDir(stateDir: string): string {
  return path.join(stateDir, 'chat', 'history');
}

/** A stable key of a repository path (case-insensitive where the file system usually is). */
export function repositoryKey(root: string, platform: NodeJS.Platform): string {
  const fold = platform === 'win32' || platform === 'darwin';
  return createHash('sha256')
    .update(fold ? root.toLowerCase() : root, 'utf8')
    .digest('hex')
    .slice(0, 32);
}

/** The history file of one repository. */
export function historyFile(stateDir: string, root: string, platform: NodeJS.Platform): string {
  return path.join(historyDir(stateDir), `${repositoryKey(root, platform)}.json`);
}

function clip(text: string): string {
  const redacted = redactor.redact(text);
  return redacted.length > MAX_FIELD_CHARS ? `${redacted.slice(0, MAX_FIELD_CHARS - 40)}\n[cut: too long to keep]` : redacted;
}

/** Redact every string of a value (tool-call arguments). */
function redactValue(value: unknown, depth = 0): unknown {
  if (typeof value === 'string') return clip(value);
  if (depth > 32 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.slice(0, 1000).map((v) => redactValue(v, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(value).slice(0, 1000)) out[clip(key)] = redactValue(v, depth + 1);
  return out;
}

/** A redacted copy of a record, ready to store. */
function sanitizeRecord(record: HistoryRecord): HistoryRecord {
  switch (record.kind) {
    case 'user':
      return { ...record, text: clip(record.text) };
    case 'assistant':
      return {
        ...record,
        parts: record.parts.map((p) =>
          p.type === 'text'
            ? { type: 'text', text: clip(p.text) }
            : { type: 'tool_call', id: p.id, name: clip(p.name), input: redactValue(p.input) as Record<string, unknown> },
        ),
      };
    case 'tool_results':
      return { ...record, results: record.results.map((r) => ({ ...r, content: clip(r.content) })) };
    case 'note':
      return { ...record, title: clip(record.title), text: clip(record.text) };
    case 'event':
      return { ...record, text: clip(record.text) };
  }
}

/** The result of opening a history. */
export interface OpenedHistory {
  readonly store: HistoryStore;
  /** Set when a stored file existed but could not be loaded (it is replaced on the next save). */
  readonly warning?: string;
}

function recordBytes(record: HistoryRecord): number {
  return Buffer.byteLength(JSON.stringify(record), 'utf8') + 1;
}

/** One repository's history: an in-memory copy, saved atomically. */
export class HistoryStore {
  private items: HistoryRecord[];
  private sizes: number[];
  private total: number;

  private constructor(
    private readonly file: string,
    private readonly root: string,
    private readonly limits: HistoryLimits,
    records: HistoryRecord[],
  ) {
    this.items = records;
    this.sizes = records.map(recordBytes);
    this.total = this.sizes.reduce((a, b) => a + b, 0);
    this.trim();
  }

  /** Open (or start) the history of `root`. A missing or unreadable file starts empty. */
  static async open(
    stateDir: string,
    root: string,
    platform: NodeJS.Platform,
    limits: HistoryLimits = DEFAULT_HISTORY_LIMITS,
  ): Promise<OpenedHistory> {
    const file = historyFile(stateDir, root, platform);
    let raw: unknown;
    try {
      raw = await readJsonFileBounded(file, MAX_FILE_BYTES);
    } catch (error) {
      return {
        store: new HistoryStore(file, root, limits, []),
        warning: `the stored conversation could not be read and was not loaded (${errorMessage(error)})`,
      };
    }
    if (raw === undefined) return { store: new HistoryStore(file, root, limits, []) };
    const parsed = HistoryFileSchema.safeParse(raw);
    if (!parsed.success) {
      return {
        store: new HistoryStore(file, root, limits, []),
        warning: 'the stored conversation has an unknown format and was not loaded',
      };
    }
    return { store: new HistoryStore(file, root, limits, parsed.data.records.map(sanitizeRecord)) };
  }

  /** The stored records, oldest first. */
  records(): readonly HistoryRecord[] {
    return this.items;
  }

  /** Add a record (redacted), dropping the oldest turns beyond the caps. */
  append(record: HistoryRecord): void {
    const clean = sanitizeRecord(record);
    const size = recordBytes(clean);
    this.items.push(clean);
    this.sizes.push(size);
    this.total += size;
    this.trim();
  }

  /** Write the history to disk; an empty history removes the file. */
  async save(): Promise<void> {
    if (this.items.length === 0) {
      await rm(this.file, { force: true });
      return;
    }
    await writeJsonAtomic(this.file, { version: HISTORY_VERSION, root: this.root, records: this.items }, { mode: 0o600, dirMode: 0o700 });
  }

  /** Forget everything: the in-memory records and the file. */
  async clear(): Promise<void> {
    this.items = [];
    this.sizes = [];
    this.total = 0;
    await rm(this.file, { force: true });
  }

  /**
   * Drop whole user turns from the front while a cap is exceeded, so a tool call never loses its
   * result. The newest turn is always kept.
   */
  private trim(): void {
    const isUser = (i: number): boolean => this.items[i]?.kind === 'user';
    let keepFrom = this.items.length - 1;
    while (keepFrom > 0 && !isUser(keepFrom)) keepFrom -= 1;
    if (!isUser(keepFrom)) keepFrom = this.items.length - 1;
    let start = 0;
    let count = this.items.length;
    let total = this.total;
    while (start < keepFrom && (count > this.limits.maxRecords || total > this.limits.maxBytes)) {
      // A user record goes with its whole turn; anything else before a turn goes alone.
      let cut = start + 1;
      if (isUser(start)) while (cut < keepFrom && !isUser(cut)) cut += 1;
      for (let i = start; i < cut; i++) total -= this.sizes[i] ?? 0;
      count -= cut - start;
      start = cut;
    }
    if (start === 0) return;
    this.items = this.items.slice(start);
    this.sizes = this.sizes.slice(start);
    this.total = total;
  }
}

/** The conversation the model may see: user, assistant and tool-result records, in order. */
export function conversationFromRecords(records: readonly HistoryRecord[]): ChatMessage[] {
  const out: ChatMessage[] = [];
  for (const record of records) {
    if (record.kind === 'user') out.push({ role: 'user', parts: [{ type: 'text', text: record.text }] });
    else if (record.kind === 'assistant') out.push({ role: 'assistant', parts: record.parts as AssistantPart[] });
    else if (record.kind === 'tool_results') out.push({ role: 'user', parts: record.results as ToolResultPart[] });
  }
  return out;
}

/** Options of [`deleteChatHistory`]. */
export interface DeleteHistoryOptions {
  /** Delete this repository's history only; without it, every history is deleted. */
  readonly root?: string;
  readonly platform: NodeJS.Platform;
}

/** Delete stored conversations. Returns how many history files were removed. */
export async function deleteChatHistory(stateDir: string, options: DeleteHistoryOptions): Promise<number> {
  if (options.root !== undefined) {
    const file = historyFile(stateDir, options.root, options.platform);
    try {
      await rm(file);
      return 1;
    } catch (error) {
      if (errorCode(error) === 'ENOENT') return 0;
      throw error;
    }
  }
  const dir = historyDir(stateDir);
  let names: string[];
  try {
    names = await readdir(dir);
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return 0;
    throw error;
  }
  let removed = 0;
  for (const name of names) {
    if (!HISTORY_FILE_NAME.test(name)) continue;
    await rm(path.join(dir, name), { force: true });
    removed += 1;
  }
  return removed;
}

/** A stored conversation as found on disk. */
export interface StoredHistory {
  /** Absolute path of the history file. */
  readonly file: string;
  /** The repository it is about, as the file records it; `undefined` when the file cannot be read. */
  readonly root: string | undefined;
  /** Records in the file; `undefined` when the file cannot be read or was not opened (see `MAX_DETAILED`). */
  readonly records: number | undefined;
  /** Size of the file in bytes. */
  readonly bytes: number;
}

/** Files of a listing whose records are read; later files are listed by name and size only. */
const MAX_DETAILED = 500;
/** History files listed at most. */
const MAX_LISTED = 5000;

const HISTORY_FILE_NAME = /^[0-9a-f]{32}\.json$/;

async function describeHistoryFile(file: string, bytes: number, fallbackRoot: string | undefined): Promise<StoredHistory> {
  try {
    const raw = await readJsonFileBounded(file, MAX_FILE_BYTES);
    const parsed = HistoryFileSchema.safeParse(raw);
    if (parsed.success) return { file, root: parsed.data.root, records: parsed.data.records.length, bytes };
  } catch {
    // An unreadable file is still listed, and can still be deleted.
  }
  return { file, root: fallbackRoot, records: undefined, bytes };
}

/**
 * The stored conversations that `deleteChatHistory` would remove for the same options: one
 * repository's, or every repository's (at most 5000, in file-name order). Nothing is changed.
 */
export async function listChatHistories(stateDir: string, options: DeleteHistoryOptions): Promise<StoredHistory[]> {
  const sizeOf = async (file: string): Promise<number | undefined> => {
    try {
      const info = await lstat(file);
      return info.isFile() ? info.size : undefined;
    } catch (error) {
      if (errorCode(error) === 'ENOENT') return undefined;
      throw error;
    }
  };
  if (options.root !== undefined) {
    const file = historyFile(stateDir, options.root, options.platform);
    const bytes = await sizeOf(file);
    return bytes === undefined ? [] : [await describeHistoryFile(file, bytes, options.root)];
  }
  const dir = historyDir(stateDir);
  let names: string[];
  try {
    names = await readdir(dir);
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return [];
    throw error;
  }
  const out: StoredHistory[] = [];
  for (const name of names.filter((n) => HISTORY_FILE_NAME.test(n)).sort().slice(0, MAX_LISTED)) {
    const file = path.join(dir, name);
    const bytes = await sizeOf(file);
    if (bytes === undefined) continue;
    out.push(out.length < MAX_DETAILED ? await describeHistoryFile(file, bytes, undefined) : { file, root: undefined, records: undefined, bytes });
  }
  return out;
}

/** What `removeChatHistories` did. */
export interface RemovedHistories {
  /** Files that were removed. */
  readonly removed: readonly StoredHistory[];
  /** Files that were already gone. */
  readonly gone: readonly StoredHistory[];
  /** Files that could not be removed, with the reason. */
  readonly failed: ReadonlyArray<{ readonly entry: StoredHistory; readonly message: string }>;
}

/**
 * Remove exactly the listed history files, and nothing else. A file that is not a history file of
 * `stateDir` is refused, so a listing can never be used to delete another file.
 */
export async function removeChatHistories(stateDir: string, entries: readonly StoredHistory[]): Promise<RemovedHistories> {
  const dir = historyDir(stateDir);
  const removed: StoredHistory[] = [];
  const gone: StoredHistory[] = [];
  const failed: Array<{ entry: StoredHistory; message: string }> = [];
  for (const entry of entries) {
    if (path.dirname(entry.file) !== dir || !HISTORY_FILE_NAME.test(path.basename(entry.file))) {
      failed.push({ entry, message: 'it is not a stored conversation of this state directory' });
      continue;
    }
    try {
      await rm(entry.file);
      removed.push(entry);
    } catch (error) {
      if (errorCode(error) === 'ENOENT') gone.push(entry);
      else failed.push({ entry, message: errorMessage(error) });
    }
  }
  return { removed, gone, failed };
}
