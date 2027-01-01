/**
 * Applying a proposal after the user's explicit yes, the re-scan that follows, and undo.
 *
 * Before anything is written, every file is checked again (path rules, no symbolic link, still
 * inside the root) and must still hold exactly the bytes the fix was validated against. The
 * original bytes go to a backup in the user's state directory, outside the tree; then the new
 * contents replace the files atomically. The engine re-scans the repository, the session goes on
 * with that scan, and the result says whether the finding's occurrence id is gone, whether the
 * changed files could be analysed in full, which findings are new and where the backup is.
 *
 * HunterKai never runs the repository's code, tests, package scripts or any command here: the
 * re-scan is the engine's static scan.
 *
 * @module
 */

import { readFile } from 'node:fs/promises';

import { EngineRpcError } from '../../engine/errors.js';
import { errorMessage } from '../../errors.js';
import { displayLine } from '../display.js';
import type { ChatEvent, FixResultView, RescanView, UndoResultView } from '../events.js';
import type { ChatEngine, ScanState } from '../tools.js';
import { engineFailureText, outsidePolicyConfig } from '../tools.js';
import {
  FilesNotPutBackError,
  createBackup,
  listBackups,
  newBackupId,
  pruneBackups,
  removeBackup,
  replaceFiles,
  restoreBackup,
  sha256Hex,
  type PlannedWrite,
} from './backup.js';
import type { PendingFix } from './flow.js';
import { compareScans, notFullyAnalysed } from './rescan.js';
import { checkRepositoryFile } from './source-file.js';

/** What applying a fix needs from its session. */
export interface ApplyContext {
  readonly root: string;
  readonly platform: NodeJS.Platform;
  readonly stateDir: string;
  readonly trusted: boolean;
  readonly engine: ChatEngine;
  readonly scans: ScanState;
  /** The route policy kept outside the tree, read by the re-scan as by every scan of the session. */
  readonly outsidePolicy?: () => Promise<string | undefined>;
  /** Cancels the re-scan (the files are written either way). */
  readonly signal: AbortSignal;
  readonly emit: (event: ChatEvent) => void;
  readonly now: () => Date;
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

/** Apply a pending fix: check, back up, write atomically, re-scan. Never throws. */
export async function applyPendingFix(ctx: ApplyContext, pending: PendingFix): Promise<FixResultView> {
  const { view } = pending;
  const notApplied = (reason: string): FixResultView => {
    const safe = displayLine(reason, 1000);
    return { applied: false, proposalId: view.proposalId, findingId: view.findingId, reason: safe, summary: `Nothing was changed: ${safe}` };
  };
  if (!ctx.trusted) return notApplied('the repository is not marked trusted');

  const writes: PlannedWrite[] = [];
  for (const change of pending.changes) {
    const rel = change.file.rel;
    const checked = await checkRepositoryFile(ctx.root, rel, ctx.platform);
    if ('refused' in checked) return notApplied(`${rel}: ${checked.refused}`);
    let current: Buffer;
    try {
      current = await readFile(checked.abs);
    } catch {
      return notApplied(`${rel} cannot be read`);
    }
    if (sha256Hex(current) !== change.file.sha256) {
      return notApplied(`${rel} changed after the fix was proposed; ask for a new fix`);
    }
    writes.push({ rel, abs: checked.abs, content: change.content, mode: checked.mode, original: current });
  }

  const backupId = newBackupId(ctx.now());
  let backupDir: string;
  try {
    backupDir = await createBackup(
      ctx.stateDir,
      ctx.platform,
      {
        id: backupId,
        root: ctx.root,
        created: ctx.now().toISOString(),
        findingId: pending.finding.id.slice(0, 64),
        occurrenceId: pending.finding.occurrence_id.slice(0, 64),
        baselineScanId: pending.baseline.scanId,
        files: writes.map((w, k) => ({
          path: w.rel,
          before: sha256Hex(w.original),
          after: sha256Hex(w.content),
          mode: w.mode,
          blob: `${k}.bin`,
        })),
      },
      writes.map((w) => w.original),
    );
  } catch (error) {
    return notApplied(`the backup could not be written (${errorMessage(error)})`);
  }
  try {
    await replaceFiles(writes);
  } catch (error) {
    if (error instanceof FilesNotPutBackError) {
      // The backup is now the only copy of what these files held.
      const kept = displayLine(backupDir, 4096);
      const reason = displayLine(error.message, 2000);
      return {
        applied: false,
        proposalId: view.proposalId,
        findingId: view.findingId,
        reason,
        backupDir: kept,
        summary: `The change failed halfway (${reason}). The original content is in ${kept}.`,
      };
    }
    await removeBackup(backupDir).catch(() => undefined);
    return notApplied(errorMessage(error));
  }
  const files = writes.map((w) => displayLine(w.rel, 512));
  ctx.emit({ type: 'fix_applied', proposalId: view.proposalId, backupId, files });
  await pruneBackups(ctx.stateDir, ctx.root, ctx.platform).catch(() => undefined);

  const rescan = await rescanAfterFix(ctx, pending);
  const written = `Applied the fix for ${view.findingId} to ${plural(files.length, 'file')} (backup ${backupId}; undo restores them).`;
  return {
    applied: true,
    proposalId: view.proposalId,
    findingId: view.findingId,
    occurrenceId: view.occurrenceId,
    backupId,
    backupDir: displayLine(backupDir, 4096),
    files,
    rescan,
    summary: `${written} ${rescan.summary}`,
  };
}

/** Re-scan the repository and compare the result with the scan the fix was based on. */
async function rescanAfterFix(ctx: ApplyContext, pending: PendingFix): Promise<RescanView> {
  const occurrenceId = pending.finding.occurrence_id;
  try {
    const result = await ctx.engine.scan(
      { root: ctx.root, config: { mode: 'offline', trusted: ctx.trusted, ...(await outsidePolicyConfig(ctx)) } },
      {
        signal: ctx.signal,
        onProgress: (progress) => ctx.emit({ type: 'scan_progress', phase: progress.phase, done: progress.done, total: progress.total }),
      },
    );
    ctx.scans.adopt(result);
    ctx.emit({ type: 'scan_finished', scanId: displayLine(result.scan_id, 128), summary: result.summary });
    const failures = (result.summary.failures ?? []).map((failure) => displayLine(failure, 1000));
    if (failures.length > 0) {
      // What a failed stage left out must not read as fixed.
      const message = failures.join(' ');
      return {
        state: 'failed',
        message,
        summary: `The files were changed, but the re-scan is not complete. ${message} Scan again to check, or undo.`,
      };
    }
    const after = await ctx.scans.findings(result.scan_id);
    let stillPresent: boolean | undefined;
    try {
      await ctx.engine.explain({ id: occurrenceId, scan_id: result.scan_id });
      stillPresent = true;
    } catch (error) {
      if (error instanceof EngineRpcError && error.kind === 'unknown_finding') stillPresent = false;
      else stillPresent = undefined;
    }
    let unread: string[] = [];
    if (stillPresent !== true) {
      const { ledger } = await ctx.engine.coverage({ scan_id: result.scan_id, files: true, max_chars: 200 });
      unread = notFullyAnalysed(ledger, pending.changes.map((change) => change.file.rel), pending.finding.class);
    }
    return compareScans({
      baseline: pending.baseline,
      after,
      findingId: pending.finding.id,
      occurrenceId,
      ...(stillPresent !== undefined ? { stillPresent } : {}),
      notFullyAnalysed: unread,
    });
  } catch (error) {
    const message = ctx.signal.aborted ? 'the re-scan was cancelled' : engineFailureText(error, undefined);
    const safe = displayLine(message, 1000);
    return {
      state: 'failed',
      message: safe,
      summary: `The files were changed, but the re-scan did not finish (${safe}); scan again to check, or undo.`,
    };
  }
}

/** What undo needs from its session. */
export interface UndoContext {
  readonly root: string;
  readonly platform: NodeJS.Platform;
  readonly stateDir: string;
  readonly trusted: boolean;
  readonly scans: ScanState;
}

function sameRoot(a: string, b: string, platform: NodeJS.Platform): boolean {
  return platform === 'win32' || platform === 'darwin' ? a.toLowerCase() === b.toLowerCase() : a === b;
}

/**
 * Restore the files of the newest fix of this repository (or of backup `backupId`) to their exact
 * bytes and modes before the fix. Refuses when a file changed after the fix, unless `force`.
 * Never throws.
 */
export async function undoFix(ctx: UndoContext, backupId?: string, force = false): Promise<UndoResultView> {
  const refuse = (message: string, id: string | null = null): UndoResultView => ({
    restored: false,
    backupId: id === null ? null : displayLine(id, 128),
    files: [],
    message: displayLine(message, 1000),
  });
  if (!ctx.trusted) return refuse('undo is available only in a repository you marked trusted');
  let backups;
  try {
    backups = await listBackups(ctx.stateDir, ctx.root, ctx.platform);
  } catch (error) {
    return refuse(`the backups cannot be read (${errorMessage(error)})`);
  }
  const backup = backupId === undefined ? backups[0] : backups.find((b) => b.manifest.id === backupId);
  if (!backup) {
    return refuse(backupId === undefined ? 'there is no applied fix to undo in this repository' : 'there is no backup with this id for this repository', backupId ?? null);
  }
  const { manifest } = backup;
  if (!sameRoot(manifest.root, ctx.root, ctx.platform)) return refuse('this backup belongs to another repository', manifest.id);
  let outcome;
  try {
    outcome = await restoreBackup(backup, ctx.platform, force);
  } catch (error) {
    return refuse(errorMessage(error), manifest.id);
  }
  if (!outcome.restored) return refuse(outcome.message, manifest.id);
  if (manifest.baselineScanId !== undefined) ctx.scans.use(manifest.baselineScanId);
  const files = outcome.files.map((f) => displayLine(f, 512));
  return {
    restored: true,
    backupId: displayLine(manifest.id, 128),
    files,
    message: displayLine(
      `Restored ${plural(files.length, 'file')} to their exact content before the fix for ${manifest.findingId}.`,
      1000,
    ),
  };
}
