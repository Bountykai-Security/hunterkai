/**
 * Where HunterKai keeps its files, and path containment checks.
 *
 * Configuration (provider settings, keys, trust records, a development engine path) and state (scan
 * runs, journals) live in per-user directories outside every scanned tree. A scanned repository
 * can therefore never plant a setting that lowers a result or routes traffic.
 *
 * @module
 */

import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

import { UsageError } from './errors.js';

/** Environment variables, as `process.env` holds them. */
export type Env = Readonly<Record<string, string | undefined>>;

/** The `path` module for a platform. */
export function pathApi(platform: NodeJS.Platform): path.PlatformPath {
  return platform === 'win32' ? path.win32 : path.posix;
}

/** A path as a person types it where no shell has replaced a leading `~` by the home directory. */
export function expandHome(typed: string, home: string, platform: NodeJS.Platform): string {
  if (typed === '~') return home;
  return typed.startsWith('~/') || (platform === 'win32' && typed.startsWith('~\\')) ? pathApi(platform).join(home, typed.slice(2)) : typed;
}

/** Look up an environment variable; names are case-insensitive on Windows. */
export function getEnv(env: Env, name: string, platform: NodeJS.Platform): string | undefined {
  const direct = env[name];
  if (direct !== undefined || platform !== 'win32') return direct;
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(env)) {
    if (key.toLowerCase() === lower) return value;
  }
  return undefined;
}

/** The directories HunterKai uses. */
export interface HunterkaiDirs {
  /** User configuration: `config.json`, `trust.json`. */
  config: string;
  /** Engine state: scan runs, journals, caches. */
  state: string;
}

/** Options for [`hunterkaiDirs`]. */
export interface DirOptions {
  env: Env;
  platform: NodeJS.Platform;
  /** The user's home directory (defaults to `os.homedir()`). */
  home?: string;
}

function absoluteOrNull(
  value: string | undefined,
  name: string,
  api: path.PlatformPath,
  strict: boolean,
): string | null {
  if (value === undefined || value === '') return null;
  if (!api.isAbsolute(value)) {
    if (strict) throw new UsageError(`${name} must be an absolute path`);
    return null;
  }
  return api.normalize(value);
}

/**
 * Resolve the configuration and state directories.
 *
 * - `HUNTERKAI_CONFIG_DIR` and `HUNTERKAI_STATE_DIR` override them (absolute paths only);
 * - Windows: `%LOCALAPPDATA%\hunterkai\config` and `%LOCALAPPDATA%\hunterkai\state`;
 * - elsewhere: `$XDG_CONFIG_HOME/hunterkai` or `~/.config/hunterkai`, and `$XDG_STATE_HOME/hunterkai`
 *   or `~/.local/state/hunterkai`.
 */
export function hunterkaiDirs(options: DirOptions): HunterkaiDirs {
  const { env, platform } = options;
  const api = pathApi(platform);
  const home = options.home ?? homedir();
  const configOverride = absoluteOrNull(
    getEnv(env, 'HUNTERKAI_CONFIG_DIR', platform),
    'HUNTERKAI_CONFIG_DIR',
    api,
    true,
  );
  const stateOverride = absoluteOrNull(
    getEnv(env, 'HUNTERKAI_STATE_DIR', platform),
    'HUNTERKAI_STATE_DIR',
    api,
    true,
  );
  if (platform === 'win32') {
    const local =
      absoluteOrNull(getEnv(env, 'LOCALAPPDATA', platform), 'LOCALAPPDATA', api, false) ??
      api.join(home, 'AppData', 'Local');
    return {
      config: configOverride ?? api.join(local, 'hunterkai', 'config'),
      state: stateOverride ?? api.join(local, 'hunterkai', 'state'),
    };
  }
  const xdgConfig =
    absoluteOrNull(getEnv(env, 'XDG_CONFIG_HOME', platform), 'XDG_CONFIG_HOME', api, false) ??
    api.join(home, '.config');
  const xdgState =
    absoluteOrNull(getEnv(env, 'XDG_STATE_HOME', platform), 'XDG_STATE_HOME', api, false) ??
    api.join(home, '.local', 'state');
  return {
    config: configOverride ?? api.join(xdgConfig, 'hunterkai'),
    state: stateOverride ?? api.join(xdgState, 'hunterkai'),
  };
}

/**
 * The canonical form of a path: resolved symbolic links when the path exists (or its nearest
 * existing ancestor does), otherwise the normalised absolute path.
 */
export function canonicalPath(p: string): string {
  const api = path;
  const absolute = api.resolve(p);
  let existing = absolute;
  const rest: string[] = [];
  // Walk up to the nearest existing ancestor, bounded by the path depth.
  for (let i = 0; i < 256; i++) {
    try {
      const real = realpathSync.native(existing);
      return rest.length > 0 ? api.join(real, ...rest.reverse()) : real;
    } catch {
      const parent = api.dirname(existing);
      if (parent === existing) break;
      rest.push(api.basename(existing));
      existing = parent;
    }
  }
  return absolute;
}

/**
 * True when `child` is `parent` or lies inside it. Both must be absolute; compare canonical paths.
 * Windows and macOS file systems are case-insensitive by default, so the comparison is too there:
 * for a safety check, a false "inside" only makes HunterKai more careful.
 */
export function isPathInside(child: string, parent: string, platform: NodeJS.Platform): boolean {
  const api = pathApi(platform);
  const fold = platform === 'win32' || platform === 'darwin';
  const c = fold ? child.toLowerCase() : child;
  const p = fold ? parent.toLowerCase() : parent;
  const rel = api.relative(p, c);
  if (rel === '') return true;
  if (api.isAbsolute(rel)) return false;
  return rel !== '..' && !rel.startsWith(`..${api.sep}`);
}

/** True when two absolute paths have the same letters. Their case does not count where the file system ignores it by default. */
export function samePath(a: string, b: string, platform: NodeJS.Platform): boolean {
  return platform === 'win32' || platform === 'darwin' ? a.toLowerCase() === b.toLowerCase() : a === b;
}
