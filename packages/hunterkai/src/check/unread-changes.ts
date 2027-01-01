/**
 * Which files of a change the scan did not read, or only in part, and why.
 *
 * The engine names the committed ones among them. A check also looks at what is not committed yet, so
 * here every file of code and every workflow that the scan did not read in full is compared with the
 * one that the base holds: those that the scan lists, and those that Git holds in a folder which the
 * scan left out as a whole or could not look into. Whatever cannot be compared counts as changed.
 *
 * What Git does not hold and the project ignores is not part of a change. In a folder that was left out
 * as a whole, a new file that Git does not know yet is not found.
 *
 * @module
 */

import { lstat } from 'node:fs/promises';
import path from 'node:path';

import { closedBecause, isCode, leftOutBecause, notReadBecause } from '../tui/scan-words.js';
import type { DirRow, FileRow, SkippedChanges } from '../types.js';
import { isCodeName, isWorkflowName } from './code-names.js';
import { SUBMODULE, compareWithDisk, filterAsync, type HeldFiles } from './held-files.js';

/** A changed file or folder that was not read in full. */
export interface UnreadChange {
  /** Its path in the checked folder. Text of the project: escape it. */
  readonly path: string;
  /** Why, in words that follow its name. */
  readonly why: string;
}

/** What a change holds that the scan did not read in full. */
export interface UnreadChanges {
  readonly files: readonly UnreadChange[];
  /** Changed files left out besides those: the engine names only the first ones. */
  readonly more: number;
  /** Folders that HunterKai could not look into although Git holds code there; the empty path is a part of the checked folder. */
  readonly closed: readonly UnreadChange[];
  /** The scan has too many files to name them, so nobody can say which changed ones were not read in full. */
  readonly unknown?: boolean;
}

/** The most files in left-out folders whose content is compared: a project can hold all its packages. */
const MAX_COMPARED_FILES = 20_000;

/** True for a file in which the scan looks for weaknesses in code. */
function matters(row: FileRow): boolean {
  return row.status !== 'analysed' && (isCode(row.kind) || row.kind === 'workflow');
}

async function exists(file: string): Promise<boolean> {
  return (await lstat(file).catch(() => undefined)) !== undefined;
}

/** The nearest of `folders` around a file; the empty path stands for the checked folder. */
function folderAround(file: string, folders: ReadonlyMap<string, unknown>): string | undefined {
  for (let end = file.lastIndexOf('/'); end > 0; end = file.lastIndexOf('/', end - 1)) {
    if (folders.has(file.slice(0, end))) return file.slice(0, end);
  }
  return folders.has('') ? '' : undefined;
}

/** The files of code and the workflows that Git holds and the scan does not list, by the folder that it left out or could not look into; without one, by `undefined`. */
function unlistedFiles(rows: readonly FileRow[], folders: ReadonlyMap<string, unknown>, { base, head, index }: HeldFiles): Map<string | undefined, string[]> {
  // The engine matches names without regard to capital letters, as some file systems do.
  const listed = new Set(rows.map((row) => row.path.toLowerCase()));
  const unlisted = new Map<string | undefined, string[]>();
  for (const file of new Set([...base.keys(), ...head.keys(), ...index.keys()])) {
    if (!(isCodeName(file) || isWorkflowName(file)) || listed.has(file.toLowerCase())) continue;
    const folder = folderAround(file, folders);
    const others = unlisted.get(folder);
    if (others === undefined) unlisted.set(folder, [file]);
    else others.push(file);
  }
  return unlisted;
}

/** The commits of other repositories that a change names anew. */
function changedSubmodules({ base, head, index }: HeldFiles): string[] {
  const named = [...head, ...index].filter(([file, held]) => held.mode === SUBMODULE && base.get(file)?.id !== held.id);
  return [...new Set(named.map(([file]) => file))];
}

/** The changed files that these rows name as not read, and the folders that the scan left out or could not look into and that hold changed ones; each with the reason. */
async function unreadAmong(rows: readonly FileRow[], leftOut: readonly DirRow[], root: string, held: HeldFiles): Promise<{ files: Map<string, string>; closed: Map<string, string> }> {
  const { base, head, index } = held;
  const changed = async (file: string): Promise<boolean> => {
    const before = base.get(file);
    if (before === undefined || [head, index].some((list) => (list.get(file) ?? before).id !== before.id)) return true;
    return (await compareWithDisk(path.join(root, file), before)) === 'changed';
  };
  const isIgnored = (row: FileRow): boolean =>
    row.status === 'skipped' && row.rule === 'git-ignored' && !base.has(row.path) && !head.has(row.path) && !index.has(row.path);
  const unread = await filterAsync(rows.filter((row) => matters(row) && !isIgnored(row)), (row) => changed(row.path));
  const files = new Map(unread.map((row) => [row.path, notReadBecause(row)]));

  const folders = new Map<string, { readonly why: string; readonly closed: boolean }>();
  for (const { path: folder, rule } of leftOut) if (rule !== 'vcs-metadata') folders.set(folder, { why: leftOutBecause(rule, true), closed: false });
  for (const row of rows) {
    const why = closedBecause(row);
    if (why !== undefined) folders.set(row.path === '.' ? '' : row.path, { why, closed: true });
  }
  const closed = new Map<string, string>();
  let left = MAX_COMPARED_FILES;
  for (const [folder, inside] of unlistedFiles(rows, folders, held)) {
    const place = folder === undefined ? undefined : folders.get(folder);
    if (folder === undefined || place === undefined) {
      // Most of them are deleted, and a file that is gone holds no finding.
      const there = await filterAsync(inside, async (file) => (await exists(path.join(root, file))) && changed(file));
      for (const file of there) files.set(file, 'not read');
      continue;
    }
    const compared = inside.slice(0, left);
    left -= compared.length;
    const count = (await filterAsync(compared, changed)).length;
    if (place.closed && count > 0) closed.set(folder, `${place.why}, and Git holds ${inside.length} file${inside.length === 1 ? '' : 's'} of code there`);
    else if (count > 0) files.set(folder, `${place.why}, ${count} changed file${count === 1 ? '' : 's'} in it`);
    else if (compared.length < inside.length) files.set(folder, `${place.why}, and it holds more files than HunterKai compares`);
  }
  return { files, closed };
}

/**
 * What the scan of `root` did not read in full among the files that are not as in the base. `rows` and
 * `leftOut` are the files that it lists and the folders that it left out as a whole; `rows` is
 * `undefined` when it lists none. `skipped`: the changed files that the engine names itself.
 */
export async function unreadChanges(rows: readonly FileRow[] | undefined, leftOut: readonly DirRow[], root: string, held: HeldFiles, skipped?: SkippedChanges): Promise<UnreadChanges> {
  const { files, closed } = rows === undefined ? { files: new Map<string, string>(), closed: new Map<string, string>() } : await unreadAmong(rows, leftOut, root, held);
  for (const file of changedSubmodules(held)) files.set(file, 'not read: a repository of its own, now at another commit. Run `hunterkai check` in it as well');

  for (const { path: name, rule, files: count } of skipped?.named ?? []) {
    if (files.has(name) || closed.has(name)) continue;
    const why = leftOutBecause(rule, count !== undefined);
    files.set(name, count === undefined ? why : `${why}, ${count} changed file${count === 1 ? '' : 's'} in it`);
  }
  const named = (skipped?.named ?? []).reduce((sum, change) => sum + (change.files ?? 1), 0);
  const list = (places: ReadonlyMap<string, string>): UnreadChange[] => [...places].map(([name, why]) => ({ path: name, why }));
  return { files: list(files), more: Math.max(0, (skipped?.files ?? 0) - named), closed: list(closed), ...(rows === undefined ? { unknown: true } : {}) };
}
