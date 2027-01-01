/**
 * Whether an installed program is a copy that will not stay, or that a repository controls.
 *
 * `npx` runs a package from a folder in npm's cache, which npm may clear at any time. A package in
 * a project's own `node_modules` changes with the project: another branch, or another dependency
 * tree, puts another program at the same path. An agent host starts what is registered with it
 * for months, so HunterKai registers neither, and starts no program found in such a place.
 *
 * @module
 */

import { existsSync } from 'node:fs';

import { pathApi } from './paths.js';

/** A copy that does not stay, or that a project controls. */
export interface PassingCopy {
  readonly kind: 'npx-cache' | 'project';
  /** The directory that holds the `node_modules` directory. */
  readonly holder: string;
}

/** The directory npm keeps the packages of `npx` in, inside its cache. */
const NPX_CACHE = '_npx';

/**
 * The directories yarn, bun and pnpm keep global packages in, with a manifest: `yarn/global` (on
 * Windows `Yarn/Data/global`), `install/global`, `global/<number>`, and from pnpm 11 on one
 * directory per installation, `pnpm/global/v<number>/<name>`.
 */
const GLOBAL_STORE = /(?:^|\/)(?:yarn\/(?:data\/)?global|install\/global|global\/\d{1,4}|pnpm\/global\/v\d{1,4}\/[^/]+)$/i;

/**
 * Say whether `file` (absolute) lies in an `npx` cache or in a project's `node_modules`. A project
 * is recognised by its `package.json` next to the outermost `node_modules`; a global installation
 * has none there, except in the global stores of some package managers. `undefined` for anything
 * else, a source checkout included.
 */
export function passingCopy(
  file: string,
  platform: NodeJS.Platform,
  exists: (file: string) => boolean = existsSync,
): PassingCopy | undefined {
  const api = pathApi(platform);
  const normal = api.normalize(file);
  const { root } = api.parse(normal);
  const segments = normal.slice(root.length).split(api.sep);
  const at = segments.findIndex((segment) => segment.toLowerCase() === 'node_modules');
  if (at === -1) return undefined;
  const above = segments.slice(0, at);
  const holder = root + above.join(api.sep);
  if (above.includes(NPX_CACHE)) return { kind: 'npx-cache', holder };
  if (GLOBAL_STORE.test(above.join('/'))) return undefined;
  return exists(api.join(holder, 'package.json')) ? { kind: 'project', holder } : undefined;
}
