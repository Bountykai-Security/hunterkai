/**
 * Asking Git about the history of a repository that may be hostile.
 *
 * The engine asks Git what changed in a diff scan. `hunterkai check` has to know what to compare with
 * before that scan begins, and afterwards which files the base holds. It keeps to the engine's rules
 * (`crates/hunterkai-universe/src/git.rs` and `repository.rs`; a test compares the lists below with
 * them):
 *
 * - **Only reads.** Git reads refs and commits, the list of files of a commit and of the index, and the
 *   attributes that the project gives its files. It never compares the working tree with them, so no
 *   filter, diff driver or file system monitor of the repository runs, and no hook does.
 * - **An environment of its own.** The search path is Git's own folder, neither the system's nor the
 *   user's configuration is read, and no `GIT_*` variable of the caller reaches it.
 * - **Settings on the command line** that come before those of the repository turn off every program a
 *   repository can name, and every transport: nothing is fetched.
 * - **A checked repository.** Git also reads the files a repository names, and they may lie anywhere,
 *   on another computer too. So in a folder that is not trusted it starts only when nothing in `.git`
 *   leads out of it. In a trusted folder there is no such check, so a linked working tree works there.
 * - **That repository and no other.** Git passes over a `.git` that is not complete and goes on in the
 *   folders above. It is told to stop at the folder that was checked.
 * - **Bounds.** Every command has a time limit and a limit of what it may print.
 *
 * The program is the one `git.ts` finds: never one that the project brings.
 *
 * @module
 */

import { execFile } from 'node:child_process';
import { lstat, open, opendir } from 'node:fs/promises';
import path from 'node:path';

import { errorCode } from '../errors.js';
import { getEnv, type Env } from '../paths.js';
import { repositoryAround } from './git.js';

/** Variables Git gets besides its search path, the null device as its global configuration and, on Windows, the system's folders. */
export const GIT_ENVIRONMENT: Readonly<Record<string, string>> = {
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_TERMINAL_PROMPT: '0',
  GIT_NO_LAZY_FETCH: '1',
  GIT_NO_REPLACE_OBJECTS: '1',
  GIT_OPTIONAL_LOCKS: '0',
  GIT_ATTR_NOSYSTEM: '1',
  GIT_PROTOCOL_FROM_USER: '0',
  GIT_ADVICE: '0',
  LC_ALL: 'C',
  LANG: 'C',
};

/** Settings given on Git's command line, ahead of the repository's own. */
export const GIT_SETTINGS: readonly string[] = [
  'core.fsmonitor=false',
  'core.hooksPath=/dev/null',
  'core.askPass=',
  'credential.helper=',
  'protocol.allow=never',
  'protocol.file.allow=never',
  'protocol.git.allow=never',
  'protocol.ssh.allow=never',
  'protocol.http.allow=never',
  'protocol.https.allow=never',
  'protocol.ext.allow=never',
  'gc.auto=0',
  'maintenance.auto=false',
  'submodule.recurse=false',
  'safe.bareRepository=explicit',
  'core.multiPackIndex=false',
];

/** Extensions of the repository format that name no place outside the repository. */
export const HARMLESS_EXTENSIONS: ReadonlySet<string> = new Set([
  'compatobjectformat',
  'noop',
  'noop-v1',
  'objectformat',
  'preciousobjects',
  'relativeworktrees',
  'submodulepathconfig',
  'worktreeconfig',
]);

/** Largest configuration file, or list of ref tables, that is read. */
const MAX_FILE_BYTES = 1024 * 1024;
/** Most entries of a `.git` folder that are looked at. */
const MAX_ENTRIES = 1_000_000;
/** The part of `HEAD` by which Git knows a repository. */
const HEAD_BYTES = 255;
/** The longest answer of a command that names a ref or a commit. */
const SHORT_ANSWER = 64 * 1024;
/** How long one command may take. */
const TIME_LIMIT_MS = 60_000;

/** Why Git gave no answer. The message is HunterKai's own. */
export class GitFailure extends Error {
  /** Git itself ended with a failure. Otherwise it did not start, took too long or printed too much. */
  readonly ended: boolean;
  /**
   * What Git said, in one line. Git repeats what stands in the files of a repository, so this can be
   * text of the project: print it like such text.
   */
  readonly said?: string;

  constructor(message: string, ended: boolean, said = '') {
    super(message);
    this.name = 'GitFailure';
    this.ended = ended;
    if (said !== '') this.said = said;
  }
}

/** Why Git is not started in a repository. The message begins with `.git` or goes on from it. */
export class RepositoryRefused extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RepositoryRefused';
  }
}

/** The history of one repository. */
export interface RepositoryHistory {
  /** The folder that holds `.git`. */
  readonly top: string;
  /** What one Git command prints, with `input` on its standard input. Fails with a [`GitFailure`]. */
  run(args: readonly string[], maxBytes?: number, input?: string): Promise<string>;
}

/** Where to find a repository, and how to treat it. */
export interface HistoryOptions {
  /** The Git program (`locateGit`). */
  readonly program: string;
  /** The canonical folder that is checked. */
  readonly root: string;
  /** The person marked it as trusted. */
  readonly trusted: boolean;
  readonly env: Env;
  readonly platform: NodeJS.Platform;
}

/** The first line of Git's error output, without control characters. */
function firstLine(text: string): string {
  const line = text.split('\n').find((l) => l.trim() !== '') ?? '';
  return line.replace(/\p{Cc}/gu, ' ').slice(0, 200).trim();
}

/** The environment of Git in `folder`: nothing of the caller's but the folders Windows needs. Git looks for a repository in `folder` alone. */
function gitEnvironment(program: string, folder: string, env: Env, platform: NodeJS.Platform): Record<string, string> {
  const out: Record<string, string> = { PATH: path.dirname(program), GIT_CEILING_DIRECTORIES: path.dirname(folder) };
  if (platform === 'win32') {
    for (const name of ['SystemRoot', 'SystemDrive', 'windir']) {
      const value = getEnv(env, name, platform);
      if (value !== undefined) out[name] = value;
    }
  }
  return { ...out, ...GIT_ENVIRONMENT, GIT_CONFIG_GLOBAL: platform === 'win32' ? 'NUL' : '/dev/null' };
}

/** Run Git once in `folder`. */
function runGit(
  { program, env, platform }: Pick<HistoryOptions, 'program' | 'env' | 'platform'>,
  folder: string,
  options: readonly string[],
  args: readonly string[],
  maxBytes: number,
  input = '',
): Promise<string> {
  const settings = GIT_SETTINGS.flatMap((setting) => ['-c', setting]);
  return new Promise((resolve, reject) => {
    const child = execFile(
      program,
      ['--no-pager', ...options, ...settings, ...args],
      { cwd: folder, env: gitEnvironment(program, folder, env, platform), shell: false, windowsHide: true, timeout: TIME_LIMIT_MS, killSignal: 'SIGKILL', maxBuffer: maxBytes, encoding: 'utf8' },
      (error, stdout, stderr) => {
        if (error === null) return resolve(stdout);
        if (error.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') return reject(new GitFailure('Git printed more than HunterKai reads', false));
        if (typeof error.code === 'number') return reject(new GitFailure('Git ended with a failure', true, firstLine(stderr)));
        if (error.killed === true) return reject(new GitFailure('Git did not finish in time', false));
        reject(new GitFailure(typeof error.code === 'string' ? 'Git could not be started' : 'Git was stopped', false));
      },
    );
    // A Git that ends before it has read everything says so with its status.
    child.stdin?.on('error', () => undefined);
    child.stdin?.end(input);
  });
}

/** True unless the system says that nothing is at `file`. */
async function exists(file: string): Promise<boolean> {
  try {
    await lstat(file);
    return true;
  } catch (error) {
    return errorCode(error) !== 'ENOENT';
  }
}

async function isFolder(file: string): Promise<boolean> {
  return (await lstat(file).catch(() => undefined))?.isDirectory() === true;
}

/** True for a folder in which a name can be looked up. Git takes a repository without that right on `objects` and `refs` for none. */
async function canLookInto(folder: string): Promise<boolean> {
  // Looking up `.` takes that right. `path.join` would leave the dot out.
  return isFolder(`${folder}${path.sep}.`);
}

/** True for a regular file that is small enough to read. */
async function isSmallFile(file: string): Promise<boolean> {
  const info = await lstat(file).catch(() => undefined);
  return info?.isFile() === true && info.size <= MAX_FILE_BYTES;
}

/** The first bytes of a regular file as text in which every byte is one character; empty when it cannot be read. */
async function beginning(file: string, bytes: number): Promise<string> {
  let handle;
  try {
    // To open a named pipe would wait for somebody to write into it.
    if (!(await lstat(file)).isFile()) return '';
    handle = await open(file, 'r');
    const { buffer, bytesRead } = await handle.read(Buffer.alloc(bytes), 0, bytes, 0);
    return buffer.toString('latin1', 0, bytesRead);
  } catch {
    return '';
  } finally {
    await handle?.close();
  }
}

/** What keeps a `.git` folder from being looked at: a link in it, or too many entries. No hook runs, so a link among them is harmless. */
async function linkProblem(gitDir: string): Promise<string | undefined> {
  const folders = [gitDir];
  let entries = 0;
  for (let folder = folders.pop(); folder !== undefined; folder = folders.pop()) {
    for await (const entry of await opendir(folder)) {
      entries += 1;
      if (entries > MAX_ENTRIES) return 'holds more files than HunterKai checks';
      if (folder === gitDir && entry.name === 'hooks') continue;
      const at = path.join(folder, entry.name);
      // Windows gives other files than links the same mark, those of a cloud drive for example.
      if (entry.isSymbolicLink() && (await lstat(at)).isSymbolicLink()) return 'holds a link';
      if (entry.isDirectory()) folders.push(at);
    }
  }
  return undefined;
}

/** One variable of a configuration file: `core.worktree` is `{ section: 'core', name: 'worktree' }`. */
interface Variable {
  readonly section: string;
  readonly name: string;
  readonly value: string;
}

/** The variables `git config --null --list` prints. A section is its name up to the first dot. */
export function parseVariables(listing: string): Variable[] {
  return listing
    .split('\0')
    .filter((record) => record !== '')
    .map((record) => {
      const end = record.indexOf('\n');
      const key = end < 0 ? record : record.slice(0, end);
      return {
        section: key.slice(0, key.includes('.') ? key.indexOf('.') : key.length).toLowerCase(),
        name: key.slice(key.lastIndexOf('.') + 1).toLowerCase(),
        value: end < 0 ? '' : record.slice(end + 1),
      };
    });
}

/** Why Git must not run with this configuration, or whether it is that of a partial clone, which can fetch. */
export function configurationProblem(variables: readonly Variable[]): string | { partial: boolean } {
  let partial = false;
  for (const { section, name, value } of variables) {
    if (section.startsWith('include')) return 'includes another file';
    if (section === 'core' && name === 'worktree') return 'sets core.worktree';
    if ((section === 'extensions' && name === 'partialclone') || (section === 'remote' && (name === 'promisor' || name === 'partialclonefilter'))) partial = true;
    else if (section === 'extensions' && name === 'refstorage') {
      if (value !== 'files' && value !== 'reftable') return 'keeps refs in another place';
    } else if (section === 'extensions' && !HARMLESS_EXTENSIONS.has(name)) return 'uses an extension that HunterKai does not know';
  }
  return { partial };
}

/** Look at a `.git` folder without starting Git in it. Refuses one that leads Git elsewhere; true for a partial clone. */
async function checkRepository(gitDir: string, configuration: (file: string) => Promise<string>): Promise<boolean> {
  const refuse = (problem: string): never => {
    throw new RepositoryRefused(problem);
  };
  if (!(await isFolder(gitDir))) return refuse('.git is a file or a link here, so its history lies elsewhere');
  let link: string | undefined;
  try {
    link = await linkProblem(gitDir);
  } catch {
    return refuse('its .git folder cannot be read completely');
  }
  if (link !== undefined) return refuse(`its .git folder ${link}`);
  if (await exists(path.join(gitDir, 'commondir'))) return refuse('its .git folder shares the history of another repository');
  const head = await beginning(path.join(gitDir, 'HEAD'), HEAD_BYTES);
  const isHead = /^ref:[ \t\r\n]*refs\//.test(head) || /^[0-9a-fA-F]{40}/.test(head);
  if (!isHead || !(await canLookInto(path.join(gitDir, 'objects'))) || !(await canLookInto(path.join(gitDir, 'refs')))) {
    return refuse('its .git folder is not a complete repository');
  }
  if (await exists(path.join(gitDir, 'objects', 'info', 'alternates'))) return refuse('its .git folder borrows objects from another place');
  let partial = false;
  for (const name of ['config', 'config.worktree']) {
    const file = path.join(gitDir, name);
    if (!(await exists(file))) continue;
    if (!(await isSmallFile(file))) return refuse(`.git/${name} cannot be read`);
    let listing: string;
    try {
      listing = await configuration(file);
    } catch (error) {
      if (error instanceof GitFailure && !error.ended) throw error;
      return refuse(`.git/${name} is not valid Git configuration`);
    }
    const found = configurationProblem(parseVariables(listing));
    if (typeof found === 'string') return refuse(`.git/${name} ${found}`);
    partial ||= found.partial;
  }
  const tables = path.join(gitDir, 'reftable', 'tables.list');
  if ((await exists(tables)) && (!(await isSmallFile(tables)) || /[/\\]/.test(await beginning(tables, MAX_FILE_BYTES)))) {
    return refuse('its .git folder names refs outside it');
  }
  return partial;
}

/**
 * The history of the repository around `root`, or `undefined` when there is none. Fails with a
 * [`RepositoryRefused`] when Git must not run in it, and with a [`GitFailure`] when Git does not read it.
 */
export async function openHistory(options: HistoryOptions): Promise<RepositoryHistory | undefined> {
  const { root, trusted, platform } = options;
  const top = repositoryAround(root, platform);
  if (top === undefined) return undefined;
  const own: string[] = [];
  if (!trusted) {
    // Git reads the file by its own grammar and follows no include. It starts outside the repository.
    const elsewhere = path.dirname(options.program);
    const configuration = (file: string): Promise<string> =>
      runGit(options, elsewhere, [], ['config', '--file', file, '--no-includes', '--null', '--list'], 4 * MAX_FILE_BYTES);
    if (await checkRepository(path.join(top, '.git'), configuration)) {
      // A Git that does not know the option could fetch, so it must not go on.
      own.push('--no-lazy-fetch');
      try {
        await runGit(options, elsewhere, own, ['version'], SHORT_ANSWER);
      } catch {
        throw new RepositoryRefused('it is a partial clone, and this Git cannot be told not to fetch the rest of it');
      }
    }
  }
  // Started at its top, Git finds the repository that was checked and no other.
  const history: RepositoryHistory = {
    top,
    run: (args, maxBytes = SHORT_ANSWER, input) => runGit(options, top, own, args, maxBytes, input),
  };
  await history.run(['rev-parse', '--git-dir']);
  return history;
}
