/**
 * The Git program the engine may run.
 *
 * The engine starts with a minimal environment whose search path holds only the system's own
 * directories (`env.ts`), where Git is usually not installed (on Windows, Git for Windows lives
 * under `Program Files`). So the CLI finds Git on the user's search path and names it in every
 * request that may run it: the file universe's Git listing of `scan` and `verify`, and the
 * change set of a diff scan. The engine checks the program again, refuses one the scanned project
 * controls, and runs it with a scrubbed environment, never as a shell command.
 *
 * `npm run` and `npx` put the `node_modules/.bin` folders of the project and of the folders above it
 * first on the search path, Yarn 2 and later a folder of starters for the same programs, and an
 * active Python virtual environment its own folder. What lies there, and in the repository, is the
 * choice of the project or of one of its dependencies, so no program is taken from such a folder
 * ([`isProjectFolder`]).
 *
 * @module
 */

import { existsSync, lstatSync, realpathSync } from 'node:fs';
import { realpath, stat } from 'node:fs/promises';

import { canonicalPath, getEnv, isPathInside, pathApi, type Env } from '../paths.js';

/** The nearest folder at or above `folder` that holds `.git` (a folder or a file), as its real path. */
export function repositoryAround(folder: string, platform: NodeJS.Platform): string | undefined {
  const api = pathApi(platform);
  for (let at = canonicalPath(folder); ; at = api.dirname(at)) {
    try {
      lstatSync(api.join(at, '.git'));
      return at;
    } catch {
      if (api.dirname(at) === at) return undefined;
    }
  }
}

function inNodeModules(folder: string, platform: NodeJS.Platform): boolean {
  return pathApi(platform).normalize(folder).toLowerCase().split(pathApi(platform).sep).includes('node_modules');
}

/** True when `folder` holds the programs of a Python virtual environment, whose `pyvenv.cfg` lies beside it. */
function isPythonEnvironment(folder: string, platform: NodeJS.Platform): boolean {
  const api = pathApi(platform);
  return existsSync(api.join(api.dirname(folder), 'pyvenv.cfg'));
}

/**
 * True when `folder` (a real path) is one of the folders Yarn 2 and later makes for a run, with a
 * starter for every program of every dependency. They lie side by side in the folder for temporary
 * files. A run inside another one has both on the search path, and `BERRY_BIN_FOLDER` names only the
 * last, so every folder beside that one counts.
 */
function isYarnFolder(folder: string, env: Env, platform: NodeJS.Platform): boolean {
  const api = pathApi(platform);
  const named = getEnv(env, 'BERRY_BIN_FOLDER', platform);
  if (named === undefined || !api.isAbsolute(named)) return false;
  return api.relative(api.dirname(canonicalPath(named)), api.dirname(folder)) === '';
}

/**
 * True when a project controls what the folder `folder` of the search path of `env` holds: it lies in
 * a `node_modules` folder or in `repository` (a real path), leads there or through it by a link, or
 * holds the programs of a Python virtual environment or of a Yarn run.
 */
export function isProjectFolder(folder: string, repository: string | undefined, env: Env, platform: NodeJS.Platform): boolean {
  const api = pathApi(platform);
  if (inNodeModules(folder, platform)) return true;
  const target = canonicalPath(folder);
  if (isYarnFolder(target, env, platform)) return true;
  if (isPythonEnvironment(api.normalize(folder), platform) || isPythonEnvironment(target, platform)) return true;
  for (let at = api.normalize(folder); ; at = api.dirname(at)) {
    let real = at;
    try {
      real = realpathSync.native(at);
    } catch {
      // Nothing is there; its name decides.
    }
    if (inNodeModules(real, platform)) return true;
    if (repository !== undefined && isPathInside(real, repository, platform)) return true;
    if (api.dirname(at) === at) return false;
  }
}

/**
 * The first `git` (`git.exe` on Windows) on the search path of `env`, in an absolute directory,
 * that is a file in no folder a project controls ([`isProjectFolder`]), as its real path. The
 * repository is the one around the scanned tree `root` (`root` itself when no folder above it holds
 * `.git`). `undefined` when there is none; the engine then looks on its own search path.
 */
export async function locateGit(env: Env, platform: NodeJS.Platform, root: string): Promise<string | undefined> {
  const api = pathApi(platform);
  const search = getEnv(env, 'PATH', platform) ?? '';
  const name = platform === 'win32' ? 'git.exe' : 'git';
  const repository = repositoryAround(root, platform) ?? canonicalPath(root);
  for (const dir of search.split(platform === 'win32' ? ';' : ':')) {
    if (dir.length === 0 || !api.isAbsolute(dir)) continue;
    const candidate = api.join(dir, name);
    try {
      const real = await realpath(candidate);
      if (!(await stat(real)).isFile()) continue;
      if (isProjectFolder(api.dirname(candidate), repository, env, platform)) continue;
      if (isProjectFolder(api.dirname(real), repository, env, platform)) continue;
      return real;
    } catch {
      // Not here; try the next directory.
    }
  }
  return undefined;
}
