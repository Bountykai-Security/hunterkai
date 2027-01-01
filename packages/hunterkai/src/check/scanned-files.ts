/**
 * The files that a scan went through, as a check needs to know them: which of them Git ignores, and how
 * many changed ones were read.
 *
 * The engine gives a row for each file. The rows of several hundred thousand files do not fit into one
 * answer of it. A check then goes on without them, and says what it cannot tell.
 *
 * @module
 */

import { z } from 'zod';

import type { EngineClient } from '../engine/client.js';
import { EngineRpcError } from '../engine/errors.js';
import type { RepositoryHistory } from '../engine/repository-history.js';
import { isCode } from '../tui/scan-words.js';
import type { CoverageLedger, FileRow, ScanResult } from '../types.js';
import { isCodeName } from './code-names.js';
import { ignoredFiles, type HeldFiles } from './held-files.js';

/** What a scan says of the files it went through. */
export interface ScannedFiles {
  /** Its coverage. The rows of the files are in `rows`. */
  readonly ledger: Omit<CoverageLedger, 'files'>;
  /** A row for each file but those that Git ignores; `undefined` when there are too many for one answer of the engine. */
  readonly rows?: readonly FileRow[];
  /** The files that Git ignores, as far as they matter to a check. Without rows nobody can say. */
  readonly ignored: ReadonlySet<string>;
  /** Changed files that were read, without those that Git ignores. */
  readonly changed: number;
  /** One of them at least is Python, JavaScript or TypeScript. */
  readonly code: boolean;
}

/** The part of a JSON report that says how many of the changed files are code. */
const ReportedChange = z.object({ diff: z.object({ changed_source_files: z.number() }) });

/** The coverage of a scan, with the rows of its files unless there are too many of them. */
async function coverageOf(client: EngineClient, scanId: string): Promise<{ ledger: CoverageLedger; listed: boolean }> {
  const ask = async (files: boolean): Promise<CoverageLedger> => (await client.coverage({ scan_id: scanId, files, max_chars: 200 })).ledger;
  try {
    return { ledger: await ask(true), listed: true };
  } catch (error) {
    // Whatever else is wrong stops the second question too.
    if (!(error instanceof EngineRpcError)) throw error;
    return { ledger: await ask(false), listed: false };
  }
}

/** How many of the changed files that a diff scan read are code, or `Infinity` when the engine does not say it. */
async function changedCodeFiles(client: EngineClient, scanId: string): Promise<number> {
  try {
    const { content = '' } = await client.report({ scan_id: scanId, format: 'json' });
    const change = ReportedChange.safeParse(JSON.parse(content));
    return change.success ? change.data.diff.changed_source_files : Infinity;
  } catch (error) {
    // The report has a row for each file too.
    if (!(error instanceof EngineRpcError)) throw error;
    return Infinity;
  }
}

/** What the scan `result` of the folder `root` went through; `held` is what the repository holds of it. */
export async function scannedFiles(client: EngineClient, { scan_id: scanId, summary }: ScanResult, history: RepositoryHistory, root: string, held: HeldFiles): Promise<ScannedFiles> {
  const { ledger, listed } = await coverageOf(client, scanId);
  // A file that was read has a hash. The others matter when they hold code.
  const asked = ledger.files.filter((row) => row.hash !== undefined || isCode(row.kind) || row.kind === 'workflow');
  const ignored = await ignoredFiles(history, root, asked.map((row) => row.path), held);
  const rows = ledger.files.filter((row) => !ignored.has(row.path));
  const known = { ledger, ...(listed ? { rows } : {}), ignored };
  if (summary.diff === undefined) {
    // The engine names the languages of the code that it read, and none when it read no code.
    if (!listed) return { ...known, changed: summary.files.analysed + summary.files.partial, code: (ledger.languages ?? []).length > 0 };
    const read = rows.filter((row) => row.status === 'analysed' || row.status === 'partial');
    return { ...known, changed: read.length, code: read.some((row) => isCode(row.kind)) };
  }
  // The engine counts these as changed, because the base does not hold them.
  const others = asked.filter((row) => ignored.has(row.path) && row.hash !== undefined && row.status !== 'skipped');
  const changed = Math.max(0, summary.diff.changed_files - others.length);
  const code = changed === 0 ? 0 : (await changedCodeFiles(client, scanId)) - others.filter((row) => isCodeName(row.path)).length;
  return { ...known, changed, code: code > 0 };
}
