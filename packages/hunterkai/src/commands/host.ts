/**
 * Running an agent host's own CLI (`claude`, `codex`): for `hunterkai mcp install`, and as the agent
 * that gets a hand-over (`hunterkai handover --to`).
 *
 * The program is looked up on `PATH` with absolute entries only (never the current directory)
 * and started without a shell. On Windows, npm installs host CLIs as `.cmd` shims, which only
 * `cmd.exe` can run; for those every argument is quoted and arguments that `cmd.exe` would
 * interpret are refused.
 *
 * Such a shim starts `node` by its bare name, and the user may well be inside a repository they do
 * not trust. So `mcp install` never starts the program in the current directory, and on Windows the
 * program is told not to look there for programs either: a `node.cmd` in the repository is not run.
 * `npx`, `npm run`, Yarn and an active Python virtual environment put a project's own programs first
 * on `PATH`; those entries are left out as well, with every other one in the repository around the
 * current directory or the folder handed over.
 *
 * @module
 */

import { execFile, spawn } from 'node:child_process';
import { accessSync, constants, statSync } from 'node:fs';
import path from 'node:path';

import { isProjectFolder, repositoryAround } from '../engine/git.js';
import { UsageError } from '../errors.js';
import { escapeLine } from '../escape.js';
import { canonicalPath, getEnv, isPathInside, pathApi, type Env } from '../paths.js';

/** The result of a host command. */
export interface HostCommandResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

/** Runs `file` (absolute) with `args`, started in the directory `cwd` (absolute). */
export type RunHostCommand = (
  file: string,
  args: readonly string[],
  env: Record<string, string>,
  cwd: string,
) => Promise<HostCommandResult>;

/** Find an executable on `PATH`, ignoring relative entries. `undefined` when absent. */
export function findOnPath(name: string, env: Env, platform: NodeJS.Platform): string | undefined {
  const api = pathApi(platform);
  const pathVar = getEnv(env, 'PATH', platform) ?? '';
  const dirs = pathVar.split(platform === 'win32' ? ';' : ':').filter((d) => d.length > 0 && api.isAbsolute(d));
  const extensions =
    platform === 'win32'
      ? (getEnv(env, 'PATHEXT', platform) ?? '.COM;.EXE;.BAT;.CMD')
          .split(';')
          .map((e) => e.trim().toLowerCase())
          .filter((e) => ['.com', '.exe', '.bat', '.cmd'].includes(e))
      : [''];
  for (const dir of dirs) {
    for (const ext of extensions) {
      const candidate = api.join(dir, name + ext);
      try {
        if (!statSync(candidate).isFile()) continue;
        if (platform !== 'win32') accessSync(candidate, constants.X_OK);
        return candidate;
      } catch {
        // Not here.
      }
    }
  }
  return undefined;
}

/**
 * `env` with every `PATH` entry left out that lies in a `node_modules` folder (an `npx` cache
 * included) or in the repository around `cwd`, or that holds the programs of a Yarn run or of a
 * Python virtual environment: what such a folder holds is the choice of the project or of one of its
 * dependencies, not the user's. A repository that holds the user's `home` directory is the user's
 * own, and so are the programs in it.
 */
export function withoutProjectPrograms(
  env: Env,
  platform: NodeJS.Platform,
  cwd: string,
  home: string,
): Record<string, string | undefined> {
  const separator = platform === 'win32' ? ';' : ':';
  const around = repositoryAround(cwd, platform);
  const repository = around !== undefined && isPathInside(canonicalPath(home), around, platform) ? undefined : around;
  // Windows also reads an entry that stands in quotes.
  const folder = (entry: string): string => (platform === 'win32' ? entry.replaceAll('"', '') : entry);
  const out: Record<string, string | undefined> = {};
  for (const [name, value] of Object.entries(env)) {
    const isPath = platform === 'win32' ? name.toLowerCase() === 'path' : name === 'PATH';
    out[name] =
      isPath && value !== undefined
        ? value.split(separator).filter((entry) => !isProjectFolder(folder(entry), repository, env, platform)).join(separator)
        : value;
  }
  return out;
}

/** Characters `cmd.exe` would interpret even inside double quotes, or that break quoting. */
const CMD_UNSAFE = /["%!\r\n\0]/;

/** Characters PowerShell reads inside double quotes: a variable, a command, an escape or the end. */
const POWERSHELL_READS = /[$`\u201c-\u201e]/;

/**
 * Quote an argument for display, so that the shell of the system takes it as one word: `sh`, or
 * `cmd.exe` and PowerShell. Only PowerShell understands the single quotes that a character in
 * [`POWERSHELL_READS`] needs.
 */
export function quoteArg(arg: string, platform: NodeJS.Platform): string {
  if (arg.length > 0 && /^[A-Za-z0-9_./:=@+-]+$/.test(arg)) return arg;
  if (platform === 'win32') {
    if (POWERSHELL_READS.test(arg)) return `'${arg.replace(/['\u2018-\u201b]/g, '$&$&')}'`;
    // A backslash before the closing quote would escape it.
    return `"${arg.replace(/\\+$/, '$&$&')}"`;
  }
  return `'${arg.replace(/'/g, `'\\''`)}'`;
}

/** The command that trusts the repository `root`, for a line of its own: copied, it works in the shell of the system. */
export function trustLine(root: string, platform: NodeJS.Platform): string {
  return `  hunterkai trust ${escapeLine(quoteArg(root, platform))}`;
}

/** The command line as a user would type it, for display. */
export function displayCommand(file: string, args: readonly string[], platform: NodeJS.Platform): string {
  return [file, ...args].map((a) => quoteArg(a, platform)).join(' ');
}

/** The environment for a host CLI: the user's own, without HunterKai's provider keys. */
export function hostEnv(env: Env): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(env)) {
    if (value === undefined) continue;
    if (/^HUNTERKAI_/i.test(name)) continue;
    out[name] = value;
  }
  return out;
}

/**
 * The directory a host CLI starts in: the user's home directory, or the program's own directory
 * when there is no such directory. Never the current one, which may be a repository to audit.
 */
export function hostWorkingDirectory(home: string, file: string): string {
  try {
    if (path.isAbsolute(home) && statSync(home).isDirectory()) return home;
  } catch {
    // No home directory: use the program's own.
  }
  return path.dirname(file);
}

/** Windows: while this variable is set, `cmd.exe` and the programs under it find no program in the current directory. */
const NO_CURRENT_DIRECTORY = 'NoDefaultCurrentDirectoryInExePath';

/** `env` with [`NO_CURRENT_DIRECTORY`] set, whatever the case it was spelled in (names ignore case on Windows). */
function withoutCurrentDirectoryLookup(env: Record<string, string>): Record<string, string> {
  const others = Object.entries(env).filter(([name]) => name.toLowerCase() !== NO_CURRENT_DIRECTORY.toLowerCase());
  return { ...Object.fromEntries(others), [NO_CURRENT_DIRECTORY]: '1' };
}

function run(
  file: string,
  args: readonly string[],
  env: Record<string, string>,
  cwd: string,
  windowsVerbatimArguments: boolean,
): Promise<HostCommandResult> {
  return new Promise((resolve) => {
    execFile(
      file,
      [...args],
      { env, cwd, shell: false, windowsHide: true, windowsVerbatimArguments, timeout: 120_000, maxBuffer: 1024 * 1024 },
      (error, stdout, stderr) => {
        const code = error ? (typeof error.code === 'number' ? error.code : null) : 0;
        resolve({ code, stdout: String(stdout), stderr: String(stderr) });
      },
    );
  });
}

/** What the system is asked to start for a host program. */
interface HostStart {
  file: string;
  args: readonly string[];
  env: Record<string, string>;
  windowsVerbatimArguments: boolean;
}

/** How to start a host program without a shell: `.cmd`/`.bat` through `cmd.exe` with checked quoting. */
function hostStart(file: string, args: readonly string[], env: Record<string, string>): HostStart {
  if (process.platform !== 'win32') return { file, args, env, windowsVerbatimArguments: false };
  const hostEnvironment = withoutCurrentDirectoryLookup(env);
  const ext = path.extname(file).toLowerCase();
  if (ext === '.cmd' || ext === '.bat') {
    for (const arg of [file, ...args]) {
      if (CMD_UNSAFE.test(arg)) {
        throw new UsageError('a path contains a character cmd.exe would interpret (" % !); run the command by hand');
      }
    }
    const systemRoot = getEnv(env, 'SystemRoot', 'win32') ?? 'C:\\Windows';
    const cmd = path.win32.join(systemRoot, 'System32', 'cmd.exe');
    const line = [file, ...args].map((a) => `"${a}"`).join(' ');
    return { file: cmd, args: ['/d', '/s', '/c', `"${line}"`], env: hostEnvironment, windowsVerbatimArguments: true };
  }
  return { file, args, env: hostEnvironment, windowsVerbatimArguments: false };
}

/** The default [`RunHostCommand`]. */
export const runHostCommand: RunHostCommand = (file, args, env, cwd) => {
  const start = hostStart(file, args, env);
  return run(start.file, start.args, start.env, cwd, start.windowsVerbatimArguments);
};

/** How a program that had the terminal ended. */
export interface TerminalProgramEnd {
  /** Its exit status, or `null` when a signal ended it. */
  code: number | null;
}

/** Gives the terminal to `file` (absolute), started in the directory `cwd` (absolute), until it ends. */
export type RunInTerminal = (
  file: string,
  args: readonly string[],
  env: Record<string, string>,
  cwd: string,
) => Promise<TerminalProgramEnd>;

/**
 * The default [`RunInTerminal`]. While the program runs, Ctrl+C is the program's: the terminal sends
 * it to both, and HunterKai goes on afterwards. A request to end HunterKai is passed on. Rejects when
 * the program cannot be started.
 */
export const runInTerminal: RunInTerminal = (file, args, env, cwd) => {
  const start = hostStart(file, args, env);
  return new Promise((resolve, reject) => {
    const child = spawn(start.file, [...start.args], {
      env: start.env,
      cwd,
      shell: false,
      stdio: 'inherit',
      windowsVerbatimArguments: start.windowsVerbatimArguments,
    });
    const leaveToProgram = (): void => undefined;
    const passOn = (signal: NodeJS.Signals): void => void child.kill(signal);
    const release = (): void => {
      process.removeListener('SIGINT', leaveToProgram);
      process.removeListener('SIGTERM', passOn);
      process.removeListener('SIGHUP', passOn);
    };
    process.on('SIGINT', leaveToProgram);
    process.on('SIGTERM', passOn);
    process.on('SIGHUP', passOn);
    child.once('error', (error) => {
      release();
      reject(error);
    });
    child.once('close', (code) => {
      release();
      resolve({ code });
    });
  });
};
