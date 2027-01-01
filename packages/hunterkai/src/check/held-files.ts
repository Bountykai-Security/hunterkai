/**
 * The files of a repository as Git holds them, and whether a file on disk is still one of them.
 *
 * A scan reads the disk, and a push sends commits. So a check needs three lists: the files of the
 * commit that it compares with, those of the last commit, and those of the index. Git only prints the
 * lists. It could compare them with the disk too, but would then run the filters that a repository
 * names. So HunterKai compares the content itself, by the id that Git gives it. A file whose line ends
 * alone differ is the same.
 *
 * @module
 */

import { createHash } from 'node:crypto';
import { lstat, readFile, readlink } from 'node:fs/promises';
import path from 'node:path';

import { GitFailure, type RepositoryHistory } from '../engine/repository-history.js';
import { errorCode } from '../errors.js';
import type { AllNew, ComparisonBase } from './base.js';

/** A file as Git holds it. */
export interface HeldFile {
  /** `100644` for a file; see [`SUBMODULE`] for another repository. */
  readonly mode: string;
  /** The id of its content, or of the commit of another repository. */
  readonly id: string;
}

/** Files by their paths in the checked folder. Such a path is text of the project. */
export type FileList = ReadonlyMap<string, HeldFile>;

/** What the repository holds of the checked folder. */
export interface HeldFiles {
  /** In the commit that a check compares with; nothing when everything is new. */
  readonly base: FileList;
  /** In the last commit; nothing when the branch has none. */
  readonly head: FileList;
  /** In the index, which the next commit takes its files from. Without the files of an open merge conflict. */
  readonly index: FileList;
}

/** The mode of an entry that stands for a commit of another repository. */
export const SUBMODULE = '160000';

/** Attributes by which Git changes the text of a file when it stores it, besides those for line ends. */
const CONVERTING_ATTRIBUTES = ['filter', 'ident', 'working-tree-encoding'] as const;

/** The longest list of files that is read. */
const MAX_LISTING_BYTES = 256 * 1024 * 1024;
/** The largest file whose content is compared. */
const MAX_COMPARED_BYTES = 64 * 1024 * 1024;
/** Files that are compared at the same time. */
const AT_ONCE = 32;

/** The path of the checked folder from the top of its repository, with a slash at the end; empty for the top itself. */
export function prefixOf(history: RepositoryHistory, root: string): string {
  const inside = path.relative(history.top, root).split(path.sep).join('/');
  return inside === '' ? '' : `${inside}/`;
}

/** The files below `prefix` in a list of Git. An entry has some fields, a tab and the path, and ends with a NUL. */
function parseList(listing: string, prefix: string, read: (fields: readonly string[]) => HeldFile | undefined): Map<string, HeldFile> {
  const files = new Map<string, HeldFile>();
  for (let start = 0; start < listing.length; ) {
    const nul = listing.indexOf('\0', start);
    const end = nul < 0 ? listing.length : nul;
    const tab = listing.indexOf('\t', start);
    if (tab >= 0 && tab < end && listing.startsWith(prefix, tab + 1)) {
      const file = read(listing.slice(start, tab).split(' '));
      if (file !== undefined) files.set(listing.slice(tab + 1 + prefix.length, end), file);
    }
    start = end + 1;
  }
  return files;
}

/** What the repository holds of the folder `root`. Fails with a `GitFailure` when Git cannot list it. */
export async function readHeldFiles(history: RepositoryHistory, root: string, base: ComparisonBase | AllNew): Promise<HeldFiles> {
  const prefix = prefixOf(history, root);
  // `<mode> <type> <id>`
  const inCommit = async (commit: string): Promise<FileList> =>
    parseList(await history.run(['ls-tree', '-r', '-z', '--full-tree', commit], MAX_LISTING_BYTES), prefix, ([mode = '', , id = '']) => ({ mode, id }));
  // `<mode> <id> <stage>`; the stage is 0 unless there is a conflict.
  const index = parseList(await history.run(['ls-files', '--stage', '-z'], MAX_LISTING_BYTES), prefix, ([mode = '', id = '', stage]) => (stage === '0' ? { mode, id } : undefined));
  return {
    base: typeof base === 'string' ? new Map() : await inCommit(base.commit),
    head: base === 'no-commit' ? new Map() : await inCommit('HEAD'),
    index,
  };
}

/** The id Git gives this content, in the format of the id `like`. */
function contentId(content: Buffer, like: string): string {
  return createHash(like.length === 64 ? 'sha256' : 'sha1').update(`blob ${content.length}\0`).update(content).digest('hex');
}

/** True for a file without content. The index holds one for a file of which it only knows that it will be added. */
export function isEmpty({ id }: HeldFile): boolean {
  return id === contentId(Buffer.alloc(0), id);
}

/** How a file on disk compares with one that Git holds. Whatever cannot be compared counts as changed. */
export async function compareWithDisk(file: string, { id }: HeldFile): Promise<'same' | 'changed' | 'gone'> {
  try {
    const info = await lstat(file);
    // For Git, the content of a link is the path it leads to, with slashes. Windows keeps it with backslashes.
    if (info.isSymbolicLink()) return contentId(Buffer.from((await readlink(file)).replaceAll(path.sep, '/')), id) === id ? 'same' : 'changed';
    if (!info.isFile() || info.size > MAX_COMPARED_BYTES) return 'changed';
    const content = await readFile(file);
    if (contentId(content, id) === id) return 'same';
    const lines = content.toString('latin1');
    return lines.includes('\r\n') && contentId(Buffer.from(lines.replaceAll('\r\n', '\n'), 'latin1'), id) === id ? 'same' : 'changed';
  } catch (error) {
    const code = errorCode(error);
    return code === 'ENOENT' || code === 'ENOTDIR' ? 'gone' : 'changed';
  }
}

/** The items for which `test` holds, in their order. Some of them are tested at the same time. */
export async function filterAsync<T>(items: readonly T[], test: (item: T) => Promise<boolean>): Promise<T[]> {
  const kept: T[] = [];
  for (let i = 0; i < items.length; i += AT_ONCE) {
    const some = items.slice(i, i + AT_ONCE);
    const holds = await Promise.all(some.map(test));
    kept.push(...some.filter((_, at) => holds[at]));
  }
  return kept;
}

/** What Git prints when it is asked about these files: fields with a NUL after each. Nothing when it cannot answer. */
async function askAbout(files: readonly string[], history: RepositoryHistory, root: string, args: readonly string[]): Promise<{ readonly fields: readonly string[]; readonly prefix: string }> {
  // With the dot, a name that begins with a colon is a name and no pattern.
  const prefix = `./${prefixOf(history, root)}`;
  if (files.length === 0) return { fields: [], prefix };
  try {
    return { fields: (await history.run(args, MAX_LISTING_BYTES, files.map((file) => `${prefix}${file}\0`).join(''))).split('\0'), prefix };
  } catch (error) {
    if (!(error instanceof GitFailure)) throw error;
    return { fields: [], prefix };
  }
}

/**
 * Those of `files` whose text Git changes when it stores them, so that no id tells whether a file on
 * disk is the one that Git holds. None when Git cannot say.
 */
export async function convertedFiles(history: RepositoryHistory, root: string, files: readonly string[]): Promise<Set<string>> {
  // `<path> <attribute> <value>`
  const { fields, prefix } = await askAbout(files, history, root, ['-c', 'core.attributesFile=', 'check-attr', '-z', '--stdin', ...CONVERTING_ATTRIBUTES]);
  const converted = new Set<string>();
  for (let i = 0; i + 2 < fields.length; i += 3) {
    if (fields[i + 2] !== 'unspecified' && fields[i + 2] !== 'unset') converted.add((fields[i] ?? '').slice(prefix.length));
  }
  return converted;
}

/**
 * Those of `files` that the ignore rules of the repository name and that it does not hold, so that no
 * push sends them. None when Git cannot say. The ignore file that a person keeps for all projects is
 * not read, because Git gets no settings from outside the repository.
 */
export async function ignoredFiles(history: RepositoryHistory, root: string, files: readonly string[], { base, head, index }: HeldFiles): Promise<Set<string>> {
  const isHeld = new Set([...base.keys(), ...head.keys(), ...index.keys()].map((file) => file.toLowerCase()));
  // Git refuses the whole question for one file in another repository that the index names.
  const elsewhere = [...index].filter(([, { mode }]) => mode === SUBMODULE).map(([folder]) => `${folder}/`);
  const others = files.filter((file) => !isHeld.has(file.toLowerCase()) && !elsewhere.some((folder) => file.startsWith(folder)));
  const { fields, prefix } = await askAbout(others, history, root, ['-c', 'core.excludesFile=', 'check-ignore', '-z', '--stdin']);
  return new Set(fields.filter((name) => name !== '').map((name) => name.slice(prefix.length)));
}
