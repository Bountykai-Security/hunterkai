/**
 * Which folder an agent host may ask the MCP `scan` tool to read.
 *
 * On Windows a path can name another computer: opening `\\host\share` connects to it and may
 * offer it the user's credentials. The path of a scan is chosen by an agent, which repository text
 * can steer, so the tool refuses network and device paths, also behind a symbolic link, before
 * anything opens them. A person can still scan one from the command line.
 *
 * A server's working directory is the host's choice and says nothing about the project the agent
 * works in. So a relative path is taken from the project folder the host names, and refused when
 * it names none.
 *
 * @module
 */

import { readlink } from 'node:fs/promises';

import { UsageError } from '../errors.js';
import { show } from '../io.js';
import { getEnv, pathApi, type Env } from '../paths.js';

/** Symbolic links followed on one path, at most. */
const MAX_LINKS = 40;

const REFUSAL =
  'the scan tool reads local folders only, not network or device paths; the user can scan this one with ' +
  '`hunterkai audit <path>` in their own terminal';

const UNCLEAR_LINK =
  'the path leads through a link that names no drive; call scan again with the absolute path of the folder it leads to';

/**
 * True for a Windows path that names another computer or a device: it starts with two slashes of
 * either kind (`\\host\share`, `\\?\...`, `\\.\...`), or with the object-manager prefix `\??\`.
 */
export function isNetworkOrDevicePath(path: string, platform: NodeJS.Platform): boolean {
  return platform === 'win32' && /^[\\/](?:[\\/]|\?\?[\\/])/.test(path);
}

/** A local volume, as Windows names the target of a link to it. */
const LOCAL_VOLUME = /^\\(?:\\|\?)\?\\Volume\{[0-9a-f-]{36}\}(?:\\|$)/i;

/** A link target that leaves the folder its link is in: `..\other`. */
const CLIMBS = /(?:^|[\\/])\.\.(?:[\\/]|$)/;

/** The target of a symbolic link or junction; `undefined` for anything else. */
async function linkTargetOf(path: string): Promise<string | undefined> {
  try {
    return await readlink(path);
  } catch {
    return undefined;
  }
}

/**
 * Refuse an absolute path that is a network or device path, or that leads to one through a
 * symbolic link. Reads links one part of the path at a time, so nothing beyond a link is opened
 * before its target is checked.
 *
 * Two kinds of links that name no drive are refused, because Node does not say enough to tell where
 * Windows takes them:
 *
 * - one from the root of its volume (`\other`): the volume may be mounted in a folder;
 * - one that climbs (`..\other`) behind a link to another place. Behind a junction, Windows starts it
 *   from the path of the junction; behind a symbolic link, from the folder that link leads to. Node
 *   reads both kinds alike.
 */
export async function refuseNetworkPath(
  absolute: string,
  platform: NodeJS.Platform,
  linkTarget: (path: string) => Promise<string | undefined> = linkTargetOf,
): Promise<void> {
  if (platform !== 'win32') return;
  const api = pathApi(platform);
  const check = (path: string): void => {
    if (isNetworkOrDevicePath(path, platform)) throw new UsageError(REFUSAL);
  };
  check(absolute);
  let current = api.normalize(absolute);
  /** Whether the path has led through a link to another place. */
  let moved = false;
  for (let links = 0; links <= MAX_LINKS; links++) {
    const { root } = api.parse(current);
    const parts = current.slice(root.length).split(api.sep).filter((part) => part !== '');
    let reached = root;
    let next: string | undefined;
    for (const [i, part] of parts.entries()) {
      const at = api.join(reached, part);
      const target = await linkTarget(at);
      // A local volume is on this computer and is read like a folder. Links on it can still lead away.
      if (target === undefined || LOCAL_VOLUME.test(target)) {
        moved ||= target !== undefined;
        reached = at;
        continue;
      }
      check(target);
      if (/^[\\/]/.test(target) || (moved && CLIMBS.test(target))) throw new UsageError(UNCLEAR_LINK);
      moved ||= api.isAbsolute(target);
      next = api.resolve(reached, target, ...parts.slice(i + 1));
      check(next);
      break;
    }
    if (next === undefined) return;
    current = next;
  }
  throw new UsageError('the path has too many symbolic links');
}

/** The variable Claude Code names the project folder in, for the MCP servers it starts. */
export const PROJECT_FOLDER_VARIABLE = 'CLAUDE_PROJECT_DIR';

/** True for a path that means the same wherever the server runs: on Windows, one with a drive. */
function isFullPath(path: string, platform: NodeJS.Platform): boolean {
  return platform === 'win32' ? /^[a-z]:[\\/]/i.test(path) : pathApi(platform).isAbsolute(path);
}

/**
 * The absolute path of the folder to scan, from the `path` an agent gave. A relative one is taken
 * from the project folder the host names in [`PROJECT_FOLDER_VARIABLE`].
 */
export async function resolveScanPath(target: string, env: Env, platform: NodeJS.Platform): Promise<string> {
  // Checked as given too: resolving would bury a device prefix inside an ordinary path.
  if (isNetworkOrDevicePath(target, platform)) throw new UsageError(REFUSAL);
  let absolute = target;
  if (!isFullPath(target, platform)) {
    const project = getEnv(env, PROJECT_FOLDER_VARIABLE, platform);
    // `C:name` is relative to a folder only the server's own process knows.
    if (project === undefined || !pathApi(platform).isAbsolute(project) || (platform === 'win32' && /^[a-z]:/i.test(target))) {
      throw new UsageError(
        `${show(target)} is not an absolute path, and the agent host does not say which folder it starts from; ` +
          'call scan again with the absolute path of the folder to scan',
      );
    }
    absolute = pathApi(platform).resolve(project, target);
  }
  await refuseNetworkPath(absolute, platform);
  return absolute;
}
