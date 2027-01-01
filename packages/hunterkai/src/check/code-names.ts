/**
 * Which files hold code for HunterKai, told by their names alone. The engine decides this while it reads
 * a file (`FileKind::from_path` in `hunterkai-core`; a test compares the lists). A check needs it for
 * files that the engine did not see: those of a folder that was left out, and those that Git holds and
 * the disk does not.
 *
 * @module
 */

import { SOURCE_EXTENSIONS } from '../chat/fix/source-file.js';

/** Endings of settings and manifests, in which HunterKai looks for secrets and unsafe values. */
const SETTINGS_EXTENSIONS: ReadonlySet<string> = new Set(['json', 'yaml', 'yml', 'toml', 'ini', 'cfg', 'conf', 'env', 'properties']);

/** The part of a name after its last dot, in small letters. A dot at the beginning starts none. */
function extensionOf(file: string): string | undefined {
  const name = file.slice(file.lastIndexOf('/') + 1).toLowerCase();
  const dot = name.lastIndexOf('.');
  return dot <= 0 ? undefined : name.slice(dot + 1);
}

/** True for Python, JavaScript and TypeScript, Vue and Svelte components included. Declarations of types are no code. */
export function isCodeName(file: string): boolean {
  return SOURCE_EXTENSIONS.has(extensionOf(file) ?? '') && !/\.d\.[mc]?ts$/i.test(file);
}

/** True for a workflow of GitHub Actions. */
export function isWorkflowName(file: string): boolean {
  return /^\.github\/workflows\/.*\.ya?ml$/i.test(file);
}

/** True for every file that HunterKai would read, and for one without an ending, whose first line can name a language. */
export function mightBeRead(file: string): boolean {
  const extension = extensionOf(file);
  const name = file.slice(file.lastIndexOf('/') + 1).toLowerCase();
  return extension === undefined || isCodeName(file) || SETTINGS_EXTENSIONS.has(extension) || name.startsWith('.env.') || /^requirements.*\.txt$/.test(name);
}
