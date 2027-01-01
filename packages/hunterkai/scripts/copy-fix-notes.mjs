// Copies HunterKai's fix notes into this package so that `npm pack` ships them.
//
// The notes are written once, in `rules/fix-notes/` at the repository root, where the engine's
// rules point at them. A published package has no repository around it, so the build copies them
// to `fix-notes/` next to `package.json`, which the package's `files` list includes and which the
// chat engine reads (`src/chat/fix-notes.ts`). The copy is exact, idempotent and ordered: only
// files whose text differs are written, and a note that no longer exists in the source is removed
// from the copy.
//
// Usage: node scripts/copy-fix-notes.mjs [<source directory> <target directory>]

import { mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/** A note's file name: lower-case words joined by hyphens, then `.md`. */
const NOTE_FILE = /^[a-z0-9][a-z0-9-]{0,63}\.md$/;

/** Reads a file, or `undefined` when it does not exist. */
async function readIfPresent(file) {
  try {
    return await readFile(file);
  } catch (error) {
    if (error && error.code === 'ENOENT') return undefined;
    throw error;
  }
}

/**
 * Make `targetDir` hold exactly the notes of `sourceDir`.
 *
 * Throws when the source directory has no note, or a Markdown file whose name is not a valid note
 * id: a note under a name the chat engine would refuse to read must not be shipped silently.
 * Returns the note file names that were written and those that were removed.
 */
export async function copyFixNotes(sourceDir, targetDir) {
  let entries;
  try {
    entries = await readdir(sourceDir, { withFileTypes: true });
  } catch (error) {
    if (error && error.code === 'ENOENT') {
      throw new Error(`the fix notes directory ${sourceDir} does not exist; build from a full checkout of the repository`);
    }
    throw error;
  }
  const names = [];
  for (const entry of entries) {
    if (!entry.name.endsWith('.md')) continue;
    if (!entry.isFile()) throw new Error(`${path.join(sourceDir, entry.name)} is not a regular file`);
    if (!NOTE_FILE.test(entry.name)) {
      throw new Error(`${entry.name} is not a valid fix note name: use lower-case words joined by hyphens`);
    }
    names.push(entry.name);
  }
  names.sort();
  if (names.length === 0) throw new Error(`${sourceDir} holds no fix notes`);

  await mkdir(targetDir, { recursive: true });
  const written = [];
  for (const name of names) {
    const text = await readFile(path.join(sourceDir, name));
    const existing = await readIfPresent(path.join(targetDir, name));
    if (existing !== undefined && existing.equals(text)) continue;
    await writeFile(path.join(targetDir, name), text);
    written.push(name);
  }
  const removed = [];
  for (const entry of await readdir(targetDir, { withFileTypes: true })) {
    if (entry.name.endsWith('.md') && !names.includes(entry.name)) {
      await rm(path.join(targetDir, entry.name), { force: true });
      removed.push(entry.name);
    }
  }
  return { notes: names, written, removed };
}

/** True when this file was started as the program rather than imported. */
function isMain() {
  return process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
}

if (isMain()) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const [source, target] = process.argv.slice(2);
  const sourceDir = path.resolve(source ?? path.join(here, '..', '..', '..', 'rules', 'fix-notes'));
  const targetDir = path.resolve(target ?? path.join(here, '..', 'fix-notes'));
  try {
    const { notes, written, removed } = await copyFixNotes(sourceDir, targetDir);
    console.log(`fix notes: ${notes.length} in the package (${written.length} written, ${removed.length} removed)`);
  } catch (error) {
    console.error(`copy-fix-notes: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
