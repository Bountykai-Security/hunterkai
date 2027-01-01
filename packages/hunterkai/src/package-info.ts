/**
 * This package's own root directory and version, found from the module's location on disk (never
 * from the current directory).
 *
 * @module
 */

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/** The installed `hunterkai` package. */
export interface PackageInfo {
  /** Absolute path of the directory holding this package's `package.json`. */
  root: string;
  name: string;
  version: string;
}

let cached: PackageInfo | undefined;

/**
 * Find the `hunterkai` package that contains this module by walking up from the module's own file
 * (at most 6 levels: the compiled layout is `dist/<module>.js` or `test-build/src/<module>.js`).
 */
export function packageInfo(): PackageInfo {
  if (cached) return cached;
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 6; i++) {
    const manifest = path.join(dir, 'package.json');
    try {
      const parsed = JSON.parse(readFileSync(manifest, 'utf8')) as { name?: unknown; version?: unknown };
      if (parsed.name === 'hunterkai' && typeof parsed.version === 'string') {
        cached = { root: dir, name: parsed.name, version: parsed.version };
        return cached;
      }
    } catch {
      // No manifest here, or not ours: keep walking up.
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new Error('cannot find the hunterkai package.json next to the installed files');
}
