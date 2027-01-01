/**
 * Small file helpers: bounded reads and atomic writes.
 *
 * @module
 */

import { randomBytes } from 'node:crypto';
import { mkdir, open, readFile, rename, rm, stat, type FileHandle } from 'node:fs/promises';
import path from 'node:path';

import { HunterkaiError, errorCode, errorMessage } from './errors.js';

/** Read a UTF-8 file of at most `maxBytes`; `undefined` when it does not exist. */
export async function readTextFileBounded(
  file: string,
  maxBytes: number,
): Promise<string | undefined> {
  let size: number;
  try {
    const info = await stat(file);
    if (!info.isFile()) throw new HunterkaiError(`${file} is not a regular file`);
    size = info.size;
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return undefined;
    if (error instanceof HunterkaiError) throw error;
    throw new HunterkaiError(`cannot read ${file}: ${errorMessage(error)}`, undefined, { cause: error });
  }
  if (size > maxBytes) {
    throw new HunterkaiError(`${file} is larger than ${maxBytes} bytes; refusing to read it`);
  }
  try {
    return await readFile(file, 'utf8');
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return undefined;
    throw new HunterkaiError(`cannot read ${file}: ${errorMessage(error)}`, undefined, { cause: error });
  }
}

/** Read and parse a JSON file of at most `maxBytes`; `undefined` when it does not exist. */
export async function readJsonFileBounded(file: string, maxBytes: number): Promise<unknown> {
  const text = await readTextFileBounded(file, maxBytes);
  if (text === undefined) return undefined;
  try {
    return JSON.parse(text) as unknown;
  } catch (error) {
    throw new HunterkaiError(`${file} is not valid JSON: ${errorMessage(error)}`, undefined, {
      cause: error,
    });
  }
}

/** Whom a file belongs to, and who may do what with it, as `stat` tells it. */
export interface FileRights {
  readonly mode: number;
  readonly uid: number;
  readonly gid: number;
}

/** Options for [`writeFileAtomic`]. */
export interface AtomicWriteOptions {
  /** File mode for a new file (POSIX); default 0o600. */
  mode?: number;
  /** Mode for directories created on the way (POSIX); default 0o700. */
  dirMode?: number;
  /** Give the file exactly these rights: those of the file it takes the place of (POSIX). */
  rights?: FileRights;
}

const RENAME_RETRIES = 5;

async function renameWithRetry(from: string, to: string): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    try {
      await rename(from, to);
      return;
    } catch (error) {
      // On Windows a reader or a virus scanner can hold the target open for a moment.
      const code = errorCode(error);
      const transient = code === 'EPERM' || code === 'EACCES' || code === 'EBUSY';
      if (!transient || attempt >= RENAME_RETRIES) throw error;
      await new Promise((resolve) => setTimeout(resolve, 20 * (attempt + 1)));
    }
  }
}

/** Give an open file the rights of another one. */
async function takeOver(handle: FileHandle, { mode, uid, gid }: FileRights): Promise<void> {
  const own = await handle.stat();
  if (own.uid !== uid || own.gid !== gid) await handle.chown(uid, gid);
  // Afterwards, because a file loses some rights when it changes hands.
  await handle.chmod(mode & 0o7777);
}

/**
 * Write `data` to `file` atomically: a temporary file in the same directory, flushed to disk, then
 * renamed over the target. Readers never see a half-written file.
 */
export async function writeFileAtomic(
  file: string,
  data: string,
  options: AtomicWriteOptions = {},
): Promise<void> {
  const dir = path.dirname(file);
  await mkdir(dir, { recursive: true, mode: options.dirMode ?? 0o700 });
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
  try {
    const handle = await open(tmp, 'wx', options.mode ?? 0o600);
    try {
      await handle.writeFile(data, 'utf8');
      if (options.rights !== undefined) await takeOver(handle, options.rights);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await renameWithRetry(tmp, file);
  } catch (error) {
    await rm(tmp, { force: true }).catch(() => undefined);
    throw new HunterkaiError(`cannot write ${file}: ${errorMessage(error)}`, undefined, { cause: error });
  }
}

/** Write `value` as pretty-printed JSON with a trailing newline, atomically. */
export async function writeJsonAtomic(
  file: string,
  value: unknown,
  options?: AtomicWriteOptions,
): Promise<void> {
  await writeFileAtomic(file, `${JSON.stringify(value, null, 2)}\n`, options);
}
