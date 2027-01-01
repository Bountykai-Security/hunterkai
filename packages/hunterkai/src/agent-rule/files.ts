/**
 * The files the rule for a coding agent is written to, and how they are changed safely.
 *
 * The folder may be hostile, so nothing in it decides where HunterKai writes:
 *
 * - The names of the files are fixed. No link, junction or other redirection below the folder a person
 *   named is followed, neither for a file nor for a folder on the way to it.
 * - Where a file of the person stands, only HunterKai's section changes (`section.ts`), and the file
 *   keeps its owner and its rights. It is replaced as a whole, so nobody ever reads half of it.
 * - A file is left alone when HunterKai cannot be sure of it: when it is no UTF-8 text, too large, or
 *   has the marks of the section in a way that does not say where the section is.
 * - A change says so when it takes lines from between the marks that HunterKai did not write.
 * - Each file is looked at again right before it is changed. When it is not what the person was shown,
 *   it stays as it is.
 *
 * HunterKai remembers in its own state directory which folders it made, so that it takes only those
 * away again, and only when they are empty.
 *
 * @module
 */

import { constants } from 'node:fs';
import { access, lstat, mkdir, readFile, realpath, rmdir, stat, unlink } from 'node:fs/promises';
import path from 'node:path';

import { z } from 'zod';

import type { McpHost } from '../commands/option-choices.js';
import { UsageError, errorCode, errorMessage } from '../errors.js';
import { readJsonFileBounded, writeFileAtomic, writeJsonAtomic, type FileRights } from '../file-system.js';
import { canonicalPath, getEnv, pathApi, samePath, type Env } from '../paths.js';
import { withSection, withoutSection } from './section.js';

/** A file from which agents read their rules. */
export interface RuleFile {
  /** The folder that is taken as it is, as its real path: a project, a home folder, or the folder an agent was told to use. */
  readonly base: string;
  /** The way from there: folders, then the name of the file. */
  readonly way: readonly string[];
  /** Its name in a message; escape it. */
  readonly name: string;
  /** The agents that read it. */
  readonly hosts: readonly McpHost[];
}

/**
 * What becomes of a file. `unknownLines`: lines go that stand between HunterKai's marks and that it did
 * not write. A reason goes on from the name of the file: "is a link".
 */
export type RuleChange =
  | { readonly kind: 'create' | 'add'; readonly text: string }
  | { readonly kind: 'replace' | 'take-out'; readonly text: string; readonly unknownLines: boolean }
  | { readonly kind: 'delete'; readonly unknownLines: boolean }
  | { readonly kind: 'none' }
  | { readonly kind: 'refuse'; readonly why: string };

/** Largest file that is changed. */
const MAX_FILE_BYTES = 1024 * 1024;
/** Codex reads no more than this from all files with rules together. */
const CODEX_READS_BYTES = 32 * 1024;
/** Rights of what HunterKai makes: a rule of a project is for everybody who may read the project. */
const NEW_FILE = { mode: 0o644, dirMode: 0o755 };

const NO_LINKS = 'and HunterKai writes nothing through a link';

/** The files in a project. */
export function projectFiles(root: string, host?: McpHost): RuleFile[] {
  const files: Array<Omit<RuleFile, 'base' | 'name'>> = [
    { way: ['.claude', 'rules', 'hunterkai.md'], hosts: ['claude-code'] },
    { way: ['AGENTS.md'], hosts: ['codex', 'cursor'] },
  ];
  return files.filter(({ hosts }) => host === undefined || hosts.includes(host)).map((file) => ({ ...file, base: root, name: file.way.join('/') }));
}

/** The folders in which agents keep what counts for all projects, and the variable that names another one. */
const AGENT_FOLDERS = [
  { host: 'claude-code', folder: '.claude', variable: 'CLAUDE_CONFIG_DIR', way: ['rules', 'hunterkai.md'] },
  { host: 'codex', folder: '.codex', variable: 'CODEX_HOME', way: ['AGENTS.md'] },
] as const;

/** The files that count for all projects of a person, and the agents whose folder does not exist. */
export interface PersonalFiles {
  readonly files: readonly RuleFile[];
  readonly absent: ReadonlyArray<{ readonly host: McpHost; readonly folder: string }>;
}

/** Find the files that count for all projects. An agent without a folder of its own is not used on this computer. */
export async function personalFiles(home: string, env: Env, platform: NodeJS.Platform, host?: McpHost): Promise<PersonalFiles> {
  const files: RuleFile[] = [];
  const absent: Array<{ host: McpHost; folder: string }> = [];
  for (const agent of AGENT_FOLDERS) {
    if (host !== undefined && host !== agent.host) continue;
    const named = getEnv(env, agent.variable, platform) ?? '';
    if (named !== '' && !pathApi(platform).isAbsolute(named)) throw new UsageError(`${agent.variable} must be an absolute path`);
    const base = canonicalPath(named === '' ? home : named);
    const way = named === '' ? [agent.folder, ...agent.way] : [...agent.way];
    const folder = named === '' ? path.join(base, agent.folder) : base;
    if ((await stat(folder).catch(() => undefined))?.isDirectory() === true) files.push({ base, way, name: path.join(base, ...way), hosts: [agent.host] });
    else absent.push({ host: agent.host, folder });
  }
  return { files, absent };
}

/** What stands where a rule belongs. */
type Found =
  | { readonly kind: 'nothing' }
  | { readonly kind: 'text'; readonly file: string; readonly text: string; readonly rights: FileRights }
  | { readonly kind: 'refuse'; readonly why: string };

function refuse(why: string): { readonly kind: 'refuse'; readonly why: string } {
  return { kind: 'refuse', why };
}

/** The text of a file, its byte order mark included; `undefined` when it is no UTF-8 text. */
function decode(bytes: Uint8Array): string | undefined {
  try {
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    // Text in two bytes for each character can pass for UTF-8 with zeros in it.
    return text.includes('\0') ? undefined : text;
  } catch {
    return undefined;
  }
}

/** Read the regular file `file` of a person, unless something speaks against changing it. */
async function readOwnFile(file: string, platform: NodeJS.Platform): Promise<Found> {
  const { mode, uid, gid, nlink, size } = await lstat(file);
  if (nlink > 1) return refuse('is a link: the same file has another name too, and only one of them would change');
  if (size > MAX_FILE_BYTES) return refuse('is larger than 1 MB');
  const user = platform === 'win32' ? undefined : process.getuid?.();
  if (user !== undefined && user !== 0 && uid !== user) return refuse('belongs to another user');
  if (!(await access(file, constants.W_OK).then(() => true, () => false))) return refuse('is a file that you may not change');
  const text = decode(await readFile(file));
  return text === undefined ? refuse('is not UTF-8 text') : { kind: 'text', file, text, rights: { mode, uid, gid } };
}

/** Go from the base to the file, and say what is there. Nothing is changed, and no link is followed. */
async function look({ base, way }: RuleFile, platform: NodeJS.Platform): Promise<Found> {
  let at = base;
  try {
    for (const name of way.slice(0, -1)) {
      at = path.join(at, name);
      const info = await lstat(at);
      // Windows can lead a folder elsewhere without a link. Its real path shows that too.
      if (info.isSymbolicLink() || !samePath(await realpath(at), at, platform)) return refuse(`lies behind a link (${name}), ${NO_LINKS}`);
      if (!info.isDirectory()) return refuse(`needs a folder ${name}, and something else has that name`);
    }
    at = path.join(at, way.at(-1) ?? '');
    const info = await lstat(at);
    if (info.isSymbolicLink()) return refuse(`is a link, ${NO_LINKS}`);
    if (!info.isFile()) return refuse('is no regular file');
    // Its name as it is written there: case may not matter for finding it.
    const real = await realpath(at);
    return samePath(real, at, platform) ? await readOwnFile(real, platform) : refuse(`is a link, ${NO_LINKS}`);
  } catch (error) {
    return errorCode(error) === 'ENOENT' ? { kind: 'nothing' } : refuse(`cannot be read (${errorMessage(error)})`);
  }
}

/** What to do with what was found: put `section` in, or take it out when there is none. */
function plan(found: Found, section: string | undefined): RuleChange {
  if (found.kind === 'refuse') return found;
  const text = found.kind === 'text' ? found.text : undefined;
  if (section !== undefined) {
    const next = withSection(text, section);
    if ('unclear' in next) return refuse(next.unclear);
    const { change: kind, text: changed, unknownLines } = next;
    if (kind === 'none') return { kind };
    return kind === 'replace' ? { kind, text: changed, unknownLines } : { kind, text: changed };
  }
  const left = text === undefined ? undefined : withoutSection(text);
  if (left === undefined) return { kind: 'none' };
  if ('unclear' in left) return refuse(left.unclear);
  const { rest, unknownLines } = left;
  return rest === undefined ? { kind: 'delete', unknownLines } : { kind: 'take-out', text: rest, unknownLines };
}

/** Say what would become of a file with `section` in it, or without HunterKai's section when there is none. Nothing is changed. */
export async function planChange(file: RuleFile, section: string | undefined, platform: NodeJS.Platform): Promise<RuleChange> {
  return plan(await look(file, platform), section);
}

/** The folders HunterKai made for its rules. */
const MadeFolders = z.strictObject({ version: z.literal(1), folders: z.array(z.string()) });

function recordFile(stateDir: string): string {
  return path.join(stateDir, 'agent-rule', 'folders.json');
}

async function madeFolders(stateDir: string): Promise<string[]> {
  const record = MadeFolders.safeParse(await readJsonFileBounded(recordFile(stateDir), MAX_FILE_BYTES).catch(() => undefined));
  return record.success ? record.data.folders : [];
}

/** Without the record an empty folder stays behind, and nothing else happens. So a failure to write it is none of the command. */
async function saveMadeFolders(stateDir: string, folders: readonly string[]): Promise<void> {
  await writeJsonAtomic(recordFile(stateDir), { version: 1, folders }).catch(() => undefined);
}

/** Make the folders on the way to a file, none of them through a link. Returns those that were not there. */
async function makeFolders({ base, way }: RuleFile): Promise<string[]> {
  const made: string[] = [];
  let at = base;
  for (const name of way.slice(0, -1)) {
    at = path.join(at, name);
    try {
      await mkdir(at, { mode: NEW_FILE.dirMode });
      made.push(at);
    } catch (error) {
      if (errorCode(error) !== 'EEXIST') throw error;
      if (!(await lstat(at)).isDirectory()) break;
    }
  }
  return made;
}

/** Take away the folders on the way to a file that HunterKai made and that are empty now. */
async function removeMadeFolders({ base, way }: RuleFile, stateDir: string): Promise<void> {
  const made = await madeFolders(stateDir);
  const onTheWay = way.slice(0, -1).map((_, index) => path.join(base, ...way.slice(0, index + 1)));
  const gone = new Set<string>();
  for (const folder of onTheWay.reverse()) {
    if (!made.includes(folder)) break;
    // This fails for a folder that somebody else uses too, because it is not empty.
    if (!(await rmdir(folder).then(() => true, () => false))) break;
    gone.add(folder);
  }
  if (gone.size > 0) await saveMadeFolders(stateDir, made.filter((folder) => !gone.has(folder)));
}

/** True when a change takes lines from between the marks that HunterKai did not write. */
export function takesUnknownLines(change: RuleChange): boolean {
  return 'unknownLines' in change && change.unknownLines;
}

function sameChange(a: RuleChange, b: RuleChange): boolean {
  return a.kind === b.kind && ('text' in a ? a.text : '') === ('text' in b ? b.text : '') && takesUnknownLines(a) === takesUnknownLines(b);
}

/**
 * Do what was planned with a file, and say what was done. It stays as it is when it is not the file any
 * more that the plan was made for. When another run did the same in the meantime, nothing is left to do.
 */
export async function carryOut(
  file: RuleFile,
  section: string | undefined,
  planned: RuleChange,
  { platform, stateDir }: { readonly platform: NodeJS.Platform; readonly stateDir: string },
): Promise<RuleChange> {
  if (planned.kind === 'none' || planned.kind === 'refuse') return planned;
  let made: string[] = [];
  let done: RuleChange;
  try {
    if (planned.kind === 'create') made = await makeFolders(file);
    const found = await look(file, platform);
    done = plan(found, section);
    if (done.kind !== 'none' && done.kind !== 'refuse') {
      if (!sameChange(done, planned)) done = refuse('was changed in the meantime. Run the command again');
      else if ('text' in done) {
        if (found.kind === 'text') await writeFileAtomic(found.file, done.text, { rights: found.rights });
        else await writeFileAtomic(path.join(file.base, ...file.way), done.text, NEW_FILE);
      } else if (found.kind === 'text') {
        await unlink(found.file);
        await removeMadeFolders(file, stateDir);
      }
    }
  } catch (error) {
    done = refuse(`could not be changed (${errorMessage(error)})`);
  }
  if (made.length > 0) {
    if (done.kind === 'refuse') for (const folder of made.reverse()) await rmdir(folder).catch(() => undefined);
    else await saveMadeFolders(stateDir, [...new Set([...(await madeFolders(stateDir)), ...made])]);
  }
  return done;
}

/** Why Codex may not read the rule in a file although it is there, one sentence each; escape them. */
export async function hiddenFromCodex(file: RuleFile, change: RuleChange): Promise<string[]> {
  if (!file.hosts.includes('codex')) return [];
  const override = path.join(path.dirname(path.join(file.base, ...file.way)), 'AGENTS.override.md');
  const info = await lstat(override).catch(() => undefined);
  const counts = info?.isSymbolicLink() === true || (info?.isFile() === true && info.size > 0);
  return [
    ...(counts ? ['There is an AGENTS.override.md in the same folder. Codex reads it in place of AGENTS.md, so paste the rule there too if Codex should follow it.'] : []),
    ...('text' in change && Buffer.byteLength(change.text) > CODEX_READS_BYTES
      ? [`${file.name} is larger than 32 KiB with the rule at its end. Codex stops reading there, so it may not see the rule.`]
      : []),
  ];
}
