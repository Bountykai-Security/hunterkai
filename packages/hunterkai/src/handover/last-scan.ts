/**
 * The scan a hand-over is made from: the last completed scan of the folder when its files are still
 * the same, or a new one.
 *
 * The engine keeps the scans, and names the latest. Its id says when it began, before it read any
 * file, and its ledger has a row with the size of every file. So the files are the same when the
 * same ones are there, each as large as it was, and none was modified since: neither its content nor
 * its entry, which a copy that keeps the modification time changes as well. A scan of another version
 * does not do, because the rules can differ. Whenever HunterKai cannot tell, it scans again: that costs
 * time and is never wrong.
 *
 * @module
 */

import { lstat, readdir, stat } from 'node:fs/promises';
import path from 'node:path';

import type { EngineClient } from '../engine/client.js';
import { EngineRpcError } from '../engine/errors.js';
import { escapeLine } from '../escape.js';
import type { CoverageLedger, ScanSummary } from '../types.js';
import { FIXES_FILE_NAME } from './fixes-file.js';

/** What a hand-over asks of the engine; `EngineClient` has it. */
export type HandoverEngine = Pick<EngineClient, 'scan' | 'findings' | 'explain' | 'coverage' | 'readBaseline'>;

/** The folder to scan, as every scan of it treats it. */
export interface HandoverFolder {
  /** The canonical folder. */
  readonly root: string;
  /** The person marked it trusted, so its own settings count. */
  readonly trusted: boolean;
  /** When they did (milliseconds since 1970), as far as it is known. */
  readonly trustedSince?: number;
  /** The route policy kept for it in the user's configuration, when there is one. */
  readonly policyFile?: string;
}

/** The scan a hand-over is made from. */
export interface HandoverScan {
  readonly scanId: string;
  /** True when the scan was made for this hand-over; false for the last completed one. */
  readonly made: boolean;
  /** Why it is this scan, as the end of a sentence. */
  readonly why: string;
  /** The scan honoured the folder's own settings. It did not after `hunterkai audit`. */
  readonly trusted: boolean;
  /** The summary, when the scan was made now. */
  readonly summary?: ScanSummary;
  /** The last completed scan before this one: the ids a person read in its report are its ids. */
  readonly previousScanId?: string;
  /** There was a scan before this one, and the engine cannot read it any more. */
  readonly previousLost?: boolean;
}

/** The latest completed scan of a folder. */
export interface LastScan {
  readonly scanId: string;
  /** It honoured the folder's own settings. */
  readonly trusted: boolean;
}

/** Entries of a folder looked at before HunterKai gives up and scans again. */
const MAX_ENTRIES = 300_000;
/** Changed files named in the reason, at most. */
const MAX_NAMED = 3;
/** Where a repository keeps its settings for HunterKai: dismissals, a baseline, a route policy. */
const SETTINGS_FOLDER = '.hunterkai';

/** Why the last scan does not do when its files are damaged, after a crash for example. */
export const UNREADABLE = 'the last scan of this folder cannot be read';

/** What the engine answers about a scan it stored, or `undefined` when it cannot read that scan any more. */
async function ofStoredScan<T>(answer: Promise<T>): Promise<T | undefined> {
  try {
    return await answer;
  } catch (error) {
    if (error instanceof EngineRpcError && error.kind === 'internal_error') return undefined;
    throw error;
  }
}

/** The latest completed scan of a folder: `undefined` when there is none, `unreadable` when its files are damaged. */
async function storedScan(engine: Pick<HandoverEngine, 'readBaseline'>, root: string): Promise<LastScan | 'unreadable' | undefined> {
  const answer = await ofStoredScan(engine.readBaseline({ root, limit: 0 }));
  if (answer === undefined) return 'unreadable';
  return answer.scan_id === undefined ? undefined : { scanId: answer.scan_id, trusted: answer.scan_trusted };
}

/** The latest completed scan of a folder, or `undefined` when there is none that the engine can read. */
export async function lastScan(engine: Pick<HandoverEngine, 'readBaseline'>, root: string): Promise<LastScan | undefined> {
  const last = await storedScan(engine, root);
  return last === 'unreadable' ? undefined : last;
}

/** When a scan began (milliseconds since 1970, a whole second), from its id; `undefined` when the id does not say. */
export function scanStart(scanId: string): number | undefined {
  const time = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z-/.exec(scanId);
  if (time === null) return undefined;
  const [year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0] = time.slice(1).map(Number);
  return Date.UTC(year, month - 1, day, hour, minute, second);
}

/**
 * The files (repository-relative) that are not as the scan that began at `start` found them: changed,
 * added or gone. `undefined` when a folder cannot be read, or when there are too many entries to say.
 */
async function changedFiles(root: string, ledger: CoverageLedger, start: number): Promise<string[] | undefined> {
  const sizes = new Map(ledger.files.map((row) => [row.path, row.size]));
  const skipped = new Set(ledger.skipped_dirs.map((row) => row.path));
  const changed: string[] = [];
  const folders = [''];
  let entries = 0;
  for (let folder = folders.pop(); folder !== undefined; folder = folders.pop()) {
    let listing;
    try {
      listing = await readdir(path.join(root, folder), { withFileTypes: true });
    } catch {
      return undefined;
    }
    entries += listing.length;
    if (entries > MAX_ENTRIES) return undefined;
    const files: string[] = [];
    for (const entry of listing) {
      const rel = folder === '' ? entry.name : `${folder}/${entry.name}`;
      if (!entry.isDirectory()) files.push(rel);
      // The folder's own settings count in a trusted scan, also where the project tells Git to ignore them.
      else if (rel === SETTINGS_FOLDER || (entry.name !== '.git' && !skipped.has(rel))) folders.push(rel);
    }
    const entriesInfo = await Promise.all(files.map((rel) => lstat(path.join(root, rel)).catch(() => undefined)));
    files.forEach((rel, i) => {
      const info = entriesInfo[i];
      const size = sizes.get(rel);
      sizes.delete(rel);
      // A hand-over is written after its scan, and is no change to the project.
      if (rel === FIXES_FILE_NAME) return;
      const known = size !== undefined || (rel.startsWith(`${SETTINGS_FOLDER}/`) && skipped.has(SETTINGS_FOLDER));
      const sameSize = size === undefined || info?.isFile() !== true || info.size === size;
      if (info === undefined || !known || !sameSize || Math.max(info.mtimeMs, info.ctimeMs) >= start) changed.push(rel);
    });
  }
  sizes.delete(FIXES_FILE_NAME);
  return [...changed, ...sizes.keys()].sort();
}

/**
 * Why the last scan of a folder does not do any more, or `undefined` when it does. With `version`, one
 * that this version of HunterKai did not make does not do either.
 */
export async function scanOutdated(
  engine: HandoverEngine,
  folder: HandoverFolder,
  last: LastScan,
  version?: string,
): Promise<string | undefined> {
  if (last.trusted && !folder.trusted) return 'the last scan used the settings of this folder, which is not trusted any more';
  if (!last.trusted && folder.trusted) return 'the last scan did not use the settings of this folder, which you trust';
  const start = scanStart(last.scanId);
  if (start === undefined) return 'the last scan does not say when it began';
  if (folder.policyFile !== undefined) {
    const info = await stat(folder.policyFile).catch(() => undefined);
    if (info === undefined || info.mtimeMs >= start) return 'your route policy for this folder changed since the last scan';
  }
  const coverage = await ofStoredScan(engine.coverage({ scan_id: last.scanId, files: true, max_chars: 200 }));
  if (coverage === undefined) return UNREADABLE;
  const { engine_version: made, ledger } = coverage;
  if (version !== undefined && made !== version) {
    return made === undefined
      ? 'the last scan does not say which version of HunterKai made it'
      : `HunterKai ${escapeLine(made, 40)} made the last scan of this folder and this is ${version}`;
  }
  const changed = await changedFiles(folder.root, ledger, start);
  if (changed === undefined) return 'HunterKai cannot tell what changed since the last scan';
  if (changed.length === 0) return undefined;
  // The files HunterKai keeps its records in have names that say nothing to a person who dismissed a finding.
  const files = changed.filter((file) => !file.startsWith(`${SETTINGS_FOLDER}/`));
  const settings = `the settings for HunterKai in ${SETTINGS_FOLDER}, such as dismissals`;
  if (files.length === 0) return `${settings}, changed since the last scan`;
  const names = files.slice(0, MAX_NAMED).map((file) => escapeLine(file, 200)).join(', ');
  const more = files.length > MAX_NAMED ? ` and ${files.length - MAX_NAMED} more` : '';
  return (
    `${files.length === 1 ? '1 file' : `${files.length} files`} changed since the last scan (${names}${more})` +
    (files.length < changed.length ? `, and so did ${settings}` : '')
  );
}

/** Scan the folder now, without a model. */
export async function scanNow(engine: Pick<HandoverEngine, 'scan'>, folder: HandoverFolder): Promise<{ scanId: string; summary: ScanSummary }> {
  const result = await engine.scan({
    root: folder.root,
    config: {
      mode: 'offline',
      trusted: folder.trusted,
      ...(folder.policyFile === undefined ? {} : { policy_file: folder.policyFile }),
    },
  });
  return { scanId: result.scan_id, summary: result.summary };
}

/**
 * The last completed scan of a folder when this version made it and no file changed since, or else a
 * new one. `onScan` is told why before a new scan begins.
 */
export async function scanForHandover(
  { engine, version }: { readonly engine: HandoverEngine; readonly version: string },
  folder: HandoverFolder,
  onScan: (why: string) => void = () => undefined,
): Promise<HandoverScan> {
  const again = async (why: string, previous: Pick<HandoverScan, 'previousScanId' | 'previousLost'> = {}): Promise<HandoverScan> => {
    onScan(why);
    return { ...(await scanNow(engine, folder)), made: true, why, trusted: folder.trusted, ...previous };
  };
  const last = await storedScan(engine, folder.root);
  if (last === undefined) return again('this folder has no scan yet');
  if (last === 'unreadable') return again(UNREADABLE, { previousLost: true });
  const why = await scanOutdated(engine, folder, last, version);
  if (why === undefined) return { scanId: last.scanId, made: false, why: 'no file changed since', trusted: last.trusted, previousScanId: last.scanId };
  return again(why, why === UNREADABLE ? { previousLost: true } : { previousScanId: last.scanId });
}
