/**
 * Applying a fix atomically, with a backup outside the tree, and undoing it.
 *
 * Before any file changes, the original bytes of every file are written to a backup directory in
 * the user's state directory (`chat/fix-backups/<repository key>/<backup id>/`), with a manifest
 * that records each file's path, mode and the SHA-256 before and after. The manifest is written
 * last, so a backup without one is incomplete and ignored.
 *
 * The new contents are written to temporary files next to their targets, then renamed over them;
 * when a rename fails, the files already replaced are put back, and the backup is kept when one of
 * them could not be. Undo restores the exact original
 * bytes and modes, but only when the files still hold what the fix wrote (unless forced), so it
 * never discards the user's later edits silently.
 *
 * @module
 */

import { createHash, randomBytes } from 'node:crypto';
import { chmod, mkdir, open, readFile, readdir, rename, rm } from 'node:fs/promises';
import path from 'node:path';

import { z } from 'zod';

import { HunterkaiError, errorCode, errorMessage } from '../../errors.js';
import { readJsonFileBounded, writeJsonAtomic } from '../../file-system.js';
import { repositoryKey } from '../history.js';
import { checkRepositoryFile } from './source-file.js';

/** Backups kept per repository. */
export const MAX_BACKUPS = 20;

const BackupFileSchema = z.strictObject({
  path: z.string().min(1).max(1024),
  before: z.string().regex(/^[0-9a-f]{64}$/),
  after: z.string().regex(/^[0-9a-f]{64}$/),
  mode: z.number().int().min(0).max(0o7777),
  blob: z.string().regex(/^[0-9]{1,4}\.bin$/),
});

const ManifestSchema = z.strictObject({
  version: z.literal(1),
  id: z.string().regex(/^[0-9A-Za-z-]{1,80}$/),
  root: z.string().min(1).max(4096),
  created: z.string().max(64),
  findingId: z.string().max(64),
  occurrenceId: z.string().max(64),
  /** The scan the fix was based on: after an undo, the session works with it again. */
  baselineScanId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/).optional(),
  files: z.array(BackupFileSchema).min(1).max(64),
});

/** The manifest of one backup. */
export type BackupManifest = z.infer<typeof ManifestSchema>;

/** A backup found on disk. */
export interface StoredBackup {
  readonly dir: string;
  readonly manifest: BackupManifest;
}

/** One file to replace. */
export interface PlannedWrite {
  readonly rel: string;
  readonly abs: string;
  readonly content: Buffer;
  readonly mode: number;
  /** The bytes the file holds now, used to put it back when a later rename fails. */
  readonly original: Buffer;
}

/** SHA-256 of bytes, in hex. */
export function sha256Hex(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/** The directory of one repository's backups. */
export function backupsDir(stateDir: string, root: string, platform: NodeJS.Platform): string {
  return path.join(stateDir, 'chat', 'fix-backups', repositoryKey(root, platform));
}

/** A new backup id that sorts by time. */
export function newBackupId(now: Date): string {
  const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
  return `${stamp}-${randomBytes(4).toString('hex')}`;
}

/** Write bytes to a new file, flushed to disk, with `mode`. */
async function writeNew(file: string, data: Buffer, mode: number): Promise<void> {
  const handle = await open(file, 'wx', mode);
  try {
    await handle.writeFile(data);
    await handle.sync();
  } finally {
    await handle.close();
  }
  // The creation mode passes through the umask; set the exact bits the original had.
  await chmod(file, mode).catch(() => undefined);
}

async function renameWithRetry(from: string, to: string): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    try {
      await rename(from, to);
      return;
    } catch (error) {
      // On Windows a reader or a virus scanner can hold the target open for a moment.
      const code = errorCode(error);
      if (!(code === 'EPERM' || code === 'EACCES' || code === 'EBUSY') || attempt >= 5) throw error;
      await new Promise((resolve) => setTimeout(resolve, 20 * (attempt + 1)));
    }
  }
}

/** A staging file next to `target`, renamed over it once complete. */
function stagingPathFor(target: string): string {
  return path.join(path.dirname(target), `.${path.basename(target)}.hunterkai-${process.pid}-${randomBytes(4).toString('hex')}`);
}

function removeQuietly(files: readonly string[]): Promise<unknown> {
  return Promise.all(files.map((f) => rm(f, { force: true }).catch(() => undefined)));
}

/** A change failed halfway, and these files could not be put back to their original content. */
export class FilesNotPutBackError extends HunterkaiError {
  constructor(
    message: string,
    /** The files that hold the change, by repository-relative path. */
    readonly files: readonly string[],
    options?: ErrorOptions,
  ) {
    super(`${message}; these files could not be put back: ${files.join(', ')}`, undefined, options);
    this.name = 'FilesNotPutBackError';
  }
}

/**
 * Replace files atomically: every new content is written to a staging file next to its target
 * first, then each is renamed over its target. When a rename fails, the files already replaced
 * get their original bytes back and the error is thrown (a [`FilesNotPutBackError`] when that
 * failed for one of them).
 */
export async function replaceFiles(writes: readonly PlannedWrite[]): Promise<void> {
  const staged: string[] = [];
  try {
    for (const w of writes) {
      const staging = stagingPathFor(w.abs);
      staged.push(staging);
      await writeNew(staging, w.content, w.mode);
    }
  } catch (error) {
    await removeQuietly(staged);
    throw new HunterkaiError(`cannot write the change: ${errorMessage(error)}`, undefined, { cause: error });
  }
  let renamed = 0;
  try {
    for (const [k, w] of writes.entries()) {
      await renameWithRetry(staged[k] as string, w.abs);
      renamed += 1;
    }
  } catch (error) {
    const unrestored: string[] = [];
    for (const w of writes.slice(0, renamed)) {
      const staging = stagingPathFor(w.abs);
      try {
        await writeNew(staging, w.original, w.mode);
        await renameWithRetry(staging, w.abs);
      } catch {
        await removeQuietly([staging]);
        unrestored.push(w.rel);
      }
    }
    await removeQuietly(staged.slice(renamed));
    const message = `cannot write the change: ${errorMessage(error)}`;
    if (unrestored.length > 0) throw new FilesNotPutBackError(message, unrestored, { cause: error });
    throw new HunterkaiError(message, undefined, { cause: error });
  }
}

/** Write a backup: the original bytes of each file, then the manifest. Returns its directory. */
export async function createBackup(
  stateDir: string,
  platform: NodeJS.Platform,
  manifest: Omit<BackupManifest, 'version'>,
  originals: readonly Buffer[],
): Promise<string> {
  const dir = path.join(backupsDir(stateDir, manifest.root, platform), manifest.id);
  await mkdir(path.join(dir, 'files'), { recursive: true, mode: 0o700 });
  try {
    for (const [k, bytes] of originals.entries()) await writeNew(path.join(dir, 'files', `${k}.bin`), bytes, 0o600);
    await writeJsonAtomic(path.join(dir, 'manifest.json'), { version: 1, ...manifest }, { mode: 0o600, dirMode: 0o700 });
  } catch (error) {
    await rm(dir, { recursive: true, force: true }).catch(() => undefined);
    throw new HunterkaiError(`cannot write the backup: ${errorMessage(error)}`, undefined, { cause: error });
  }
  return dir;
}

/** The complete backups of a repository, newest first. */
export async function listBackups(stateDir: string, root: string, platform: NodeJS.Platform): Promise<StoredBackup[]> {
  const base = backupsDir(stateDir, root, platform);
  let names: string[];
  try {
    names = await readdir(base);
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return [];
    throw error;
  }
  const out: StoredBackup[] = [];
  for (const name of names.filter((n) => /^[0-9A-Za-z-]{1,80}$/.test(n)).sort().reverse()) {
    const dir = path.join(base, name);
    try {
      const parsed = ManifestSchema.safeParse(await readJsonFileBounded(path.join(dir, 'manifest.json'), 256 * 1024));
      if (parsed.success && parsed.data.id === name) out.push({ dir, manifest: parsed.data });
    } catch {
      // An unreadable backup is skipped; it is removed when backups are pruned.
    }
  }
  return out;
}

/** Remove a backup directory. */
export async function removeBackup(dir: string): Promise<void> {
  await rm(dir, { recursive: true, force: true });
}

/** Keep the newest `keep` backup directories of a repository, and remove the rest. */
export async function pruneBackups(stateDir: string, root: string, platform: NodeJS.Platform, keep = MAX_BACKUPS): Promise<void> {
  const base = backupsDir(stateDir, root, platform);
  let names: string[];
  try {
    names = (await readdir(base)).filter((n) => /^[0-9A-Za-z-]{1,80}$/.test(n)).sort().reverse();
  } catch {
    return;
  }
  for (const name of names.slice(keep)) await rm(path.join(base, name), { recursive: true, force: true }).catch(() => undefined);
}

/** The outcome of restoring a backup. */
export type RestoreOutcome = { readonly restored: true; readonly files: readonly string[] } | { readonly restored: false; readonly message: string };

/**
 * Restore the files of a backup to their exact original bytes and modes, then remove it. Refuses
 * when a file no longer holds what the fix wrote, unless `force`.
 */
export async function restoreBackup(backup: StoredBackup, platform: NodeJS.Platform, force = false): Promise<RestoreOutcome> {
  const { manifest } = backup;
  const writes: PlannedWrite[] = [];
  for (const entry of manifest.files) {
    const blob = await readFile(path.join(backup.dir, 'files', entry.blob)).catch(() => undefined);
    if (!blob || sha256Hex(blob) !== entry.before) {
      return { restored: false, message: `the backup of ${entry.path} is damaged; nothing was restored` };
    }
    const checked = await checkRepositoryFile(manifest.root, entry.path, platform);
    if ('refused' in checked) return { restored: false, message: `${entry.path}: ${checked.refused}; nothing was restored` };
    const current = await readFile(checked.abs).catch(() => undefined);
    if (!current) return { restored: false, message: `${entry.path} cannot be read; nothing was restored` };
    if (!force && sha256Hex(current) !== entry.after) {
      return {
        restored: false,
        message: `${entry.path} changed after the fix was applied; undo would discard those changes, so nothing was restored`,
      };
    }
    writes.push({ rel: entry.path, abs: checked.abs, content: blob, mode: entry.mode, original: current });
  }
  await replaceFiles(writes);
  await removeBackup(backup.dir).catch(() => undefined);
  return { restored: true, files: manifest.files.map((f) => f.path) };
}
