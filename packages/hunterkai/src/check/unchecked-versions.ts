/**
 * Versions of changed files that a push can send and that the scan did not see.
 *
 * A scan reads the disk, and a push sends commits. After a repair that is not committed, the last commit
 * still holds what was wrong, and a file that is gone from the disk is still in it. The index can hold a
 * third version, which the next commit takes. So a version in one of them that is neither the one of the
 * base nor the one on disk is named, and a check does not pass with it.
 *
 * Only the last commit is looked at. What an earlier one added and a later one took out is not found.
 *
 * @module
 */

import path from 'node:path';

import type { RepositoryHistory } from '../engine/repository-history.js';
import type { FileRow } from '../types.js';
import { mightBeRead } from './code-names.js';
import { SUBMODULE, compareWithDisk, convertedFiles, filterAsync, isEmpty, type HeldFiles } from './held-files.js';

/** Files by their paths in the checked folder, which are text of the project. */
export interface UncheckedVersions {
  /** Files of which the last commit or the index holds another version than the disk. */
  readonly files: readonly string[];
  /** Files of which HunterKai cannot tell that, because Git changes their text when it stores them. */
  readonly untold: readonly string[];
}

/**
 * Compare what the last commit and the index hold with what the scan of `root` read. `rows` are the
 * files that it lists. When it lists none, every file on disk that it might read counts as read.
 */
export async function uncheckedVersions(rows: readonly FileRow[] | undefined, root: string, history: RepositoryHistory, { base, head, index }: HeldFiles): Promise<UncheckedVersions> {
  // The engine matches names without regard to capital letters, as some file systems do.
  const wasRead = new Map(rows?.map((row) => [row.path.toLowerCase(), row.status === 'analysed' || row.status === 'partial']));
  const candidates = [...new Set([...head.keys(), ...index.keys()])].flatMap((file) => {
    const read = wasRead.get(file.toLowerCase());
    const versions = [head.get(file), index.get(file)].flatMap((held) =>
      held === undefined || held.mode === SUBMODULE || held.id === base.get(file)?.id || isEmpty(held) ? [] : [held],
    );
    return versions.length > 0 && (read ?? mightBeRead(file)) ? [{ file, versions, listed: rows === undefined || read !== undefined }] : [];
  });
  const other = await filterAsync(candidates, async ({ file, versions, listed }) => {
    const states = await Promise.all(versions.map((held) => compareWithDisk(path.join(root, file), held)));
    // One that is on disk and not listed lies in a folder that was left out, and is named with that.
    return listed ? states.some((state) => state !== 'same') : states.includes('gone');
  });
  const names = other.map(({ file }) => file);
  const converted = await convertedFiles(history, root, names);
  // Without its bytes, a name that is not Unicode leads to no file.
  const isUntold = (file: string): boolean => converted.has(file) || file.includes('\ufffd');
  return { files: names.filter((file) => !isUntold(file)), untold: names.filter(isUntold) };
}
