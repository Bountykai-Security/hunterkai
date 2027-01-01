/**
 * Fix notes: HunterKai's own remediation guidance, one Markdown file per note id
 * (`rules/fix-notes/<id>.md` in the HunterKai repository).
 *
 * The engine names a finding's note (`Finding.fix_note`); the text is read from a directory the
 * caller configured explicitly, never from a path near the scanned tree, so a repository can
 * never plant guidance that the model would take for HunterKai's own.
 *
 * The published package carries the notes in its own `fix-notes/` directory: the build copies
 * them there from `rules/fix-notes/` (`scripts/copy-fix-notes.mjs`). A source checkout that was
 * not built yet reads them from the repository's `rules/fix-notes/` instead.
 *
 * @module
 */

import { stat } from 'node:fs/promises';
import path from 'node:path';

import { readTextFileBounded } from '../file-system.js';

/** A fix-note id: lower-case words joined by hyphens. */
export const FIX_NOTE_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,63}$/;

/** Largest note read. */
export const MAX_NOTE_BYTES = 64 * 1024;

/** Reads fix notes. */
export interface FixNoteReader {
  /** The note's text, or `undefined` when it is not installed (or the id is not valid). */
  read(id: string): Promise<string | undefined>;
}

/** A reader of `<dir>/<id>.md`; without a directory every note is "not installed". */
export function fixNoteReader(dir: string | undefined): FixNoteReader {
  return {
    async read(id: string): Promise<string | undefined> {
      if (dir === undefined || !FIX_NOTE_ID_PATTERN.test(id)) return undefined;
      try {
        return await readTextFileBounded(path.join(dir, `${id}.md`), MAX_NOTE_BYTES);
      } catch {
        return undefined;
      }
    },
  };
}

async function isDirectory(dir: string): Promise<boolean> {
  try {
    return (await stat(dir)).isDirectory();
  } catch {
    return false;
  }
}

async function isFile(file: string): Promise<boolean> {
  try {
    return (await stat(file)).isFile();
  } catch {
    return false;
  }
}

/**
 * Where this package's fix notes are: its own `fix-notes/` directory when it has one, else, in a
 * source checkout (the package sits in `packages/<name>` of a repository that has `Cargo.toml`
 * and `rules/fix-notes/`), the repository's `rules/fix-notes/`. `undefined` when neither exists:
 * every note is then reported as not installed.
 */
export async function findFixNotesDir(packageRoot: string): Promise<string | undefined> {
  const own = path.join(packageRoot, 'fix-notes');
  if (await isDirectory(own)) return own;
  const packages = path.dirname(packageRoot);
  if (path.basename(packages) !== 'packages') return undefined;
  const repository = path.dirname(packages);
  const source = path.join(repository, 'rules', 'fix-notes');
  if ((await isFile(path.join(repository, 'Cargo.toml'))) && (await isDirectory(source))) return source;
  return undefined;
}
