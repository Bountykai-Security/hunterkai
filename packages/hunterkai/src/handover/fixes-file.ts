/**
 * The file a hand-over is written to, and how it is written safely into a folder that may be
 * hostile.
 *
 * - It is written only where it was announced: no link, junction or other redirection inside the
 *   scanned folder is followed, neither for the file nor for a folder on the way to it.
 * - It never takes the place of a file HunterKai did not write. HunterKai knows its own file by its
 *   first line. A new file is created only where nothing stands, and an old one is replaced as a
 *   whole (a new file takes its name), so no other name of the old file changes with it.
 *
 * @module
 */

import { open, lstat, realpath, rm, stat } from 'node:fs/promises';
import path from 'node:path';

import { HunterkaiError, UsageError, errorCode, errorMessage } from '../errors.js';
import { writeFileAtomic } from '../file-system.js';
import { show } from '../io.js';
import { isPathInside, samePath } from '../paths.js';
import { FIXES_FILE_MARK } from './document.js';

/** The name of the file, at the top of the scanned folder. */
export const FIXES_FILE_NAME = 'hunterkai-fixes.md';

/** Where a hand-over is written. */
export interface FixesTarget {
  /** The file (absolute, in a folder without links on the way). */
  readonly file: string;
  /** An earlier hand-over stands there and is replaced. */
  readonly replaces: boolean;
}

/** Another place than the default, as the person gave it. */
export interface ChosenPlace {
  /** The value of `--output`. */
  readonly output: string;
  /** The current directory a relative value starts at. */
  readonly cwd: string;
}

/**
 * Follow `folder` from the top of the file system. Links above the scanned folder are the person's
 * own; one inside it is the project's, and is refused.
 */
async function realFolder(folder: string, root: string, platform: NodeJS.Platform): Promise<string> {
  const { root: top } = path.parse(folder);
  let real: string;
  try {
    real = await realpath(top);
    for (const part of folder.slice(top.length).split(path.sep).filter((p) => p !== '')) {
      const next = path.join(real, part);
      const resolved = await realpath(next);
      if (isPathInside(next, root, platform) && !samePath(next, root, platform) && !samePath(next, resolved, platform)) {
        throw new UsageError(`${show(next)} is a link inside the scanned folder, and HunterKai writes nothing through one; choose another place with --output`);
      }
      real = resolved;
    }
    if (!(await stat(real)).isDirectory()) throw new UsageError(`${show(folder)} is not a folder`);
  } catch (error) {
    if (error instanceof UsageError) throw error;
    if (errorCode(error) === 'ENOENT') throw new UsageError(`the folder ${show(folder)} does not exist`);
    throw new UsageError(`cannot use the folder ${show(folder)}: ${errorMessage(error)}`);
  }
  return real;
}

/** The first bytes of a regular file, enough to know HunterKai's own. */
async function beginning(file: string): Promise<string> {
  const handle = await open(file, 'r');
  try {
    const { buffer, bytesRead } = await handle.read(Buffer.alloc(FIXES_FILE_MARK.length), 0, FIXES_FILE_MARK.length, 0);
    return buffer.toString('utf8', 0, bytesRead);
  } finally {
    await handle.close();
  }
}

/** What stands at `file`: nothing, or an earlier hand-over. Anything else is refused. */
async function standing(file: string, platform: NodeJS.Platform): Promise<'nothing' | 'handover'> {
  const elsewhere = 'HunterKai does not touch it; choose another place with --output';
  let info;
  try {
    info = await lstat(file);
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return 'nothing';
    throw new UsageError(`cannot look at ${show(file)}: ${errorMessage(error)}`);
  }
  if (!info.isFile() || !samePath(await realpath(file).catch(() => ''), file, platform)) {
    throw new UsageError(`${show(file)} is a link or no regular file, so ${elsewhere}`);
  }
  if ((await beginning(file)) !== FIXES_FILE_MARK) {
    throw new UsageError(`${show(file)} already exists and HunterKai did not write it, so ${elsewhere}`);
  }
  return 'handover';
}

/**
 * Decide where a hand-over of the canonical folder `root` goes, or refuse with a usage error. It
 * looks and changes nothing.
 */
export async function fixesTarget(root: string, platform: NodeJS.Platform, chosen?: ChosenPlace): Promise<FixesTarget> {
  const wanted = chosen === undefined ? path.join(root, FIXES_FILE_NAME) : path.resolve(chosen.cwd, chosen.output);
  const name = path.basename(wanted);
  if (name === '' || (platform === 'win32' && /[<>:"|?*]/.test(name))) throw new UsageError(`--output: ${show(chosen?.output ?? name)} does not name a file`);
  const file = path.join(await realFolder(path.dirname(wanted), root, platform), name);
  return { file, replaces: (await standing(file, platform)) === 'handover' };
}

/** Write `text` to `target`. What stands there is looked at again first; anything that is not HunterKai's own is refused. */
export async function writeFixesFile(target: FixesTarget, text: string, platform: NodeJS.Platform): Promise<void> {
  const { file } = target;
  if ((await standing(file, platform)) === 'handover') {
    await writeFileAtomic(file, text);
    return;
  }
  let handle;
  try {
    // `wx` creates the file and fails when anything stands there by now.
    handle = await open(file, 'wx', 0o600);
  } catch (error) {
    throw new HunterkaiError(`cannot write ${show(file)}: ${errorMessage(error)}`);
  }
  try {
    await handle.writeFile(text, 'utf8');
    await handle.sync();
    await handle.close();
  } catch (error) {
    await handle.close().catch(() => undefined);
    await rm(file, { force: true }).catch(() => undefined);
    throw new HunterkaiError(`cannot write ${show(file)}: ${errorMessage(error)}`);
  }
}
