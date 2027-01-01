/**
 * Whether the interactive app can run on this process's streams. Kept apart from the app so that
 * the commands never load the terminal UI.
 *
 * @module
 */

import type { CliIo, OutStream } from '../io.js';
import { getEnv } from '../paths.js';

/** Why the interactive app cannot run here, or `undefined` when it can. */
export function interactiveBlocker(io: CliIo): string | undefined {
  if (io.stdout.isTTY !== true) return 'standard output is not a terminal';
  if (io.stdin.isTTY !== true || typeof io.stdin.setRawMode !== 'function') return 'standard input is not a terminal';
  const term = getEnv(io.env, 'TERM', io.platform);
  if (term === 'dumb') return 'the terminal (TERM=dumb) cannot draw the app';
  const ci = getEnv(io.env, 'CI', io.platform);
  if (ci !== undefined && ci !== '' && ci !== '0' && ci.toLowerCase() !== 'false') return 'it runs in CI';
  return undefined;
}

/**
 * Whether something may move on the screen by itself: only in a terminal, and not for somebody who has
 * the screen read aloud. The app does not open in CI.
 */
export function mayAnimate(stdout: { readonly isTTY?: boolean }, readAloud: boolean): boolean {
  return stdout.isTTY === true && !readAloud;
}

/** What stands in the terminal until the app has something to show or to ask. */
export const STARTING = 'Starting HunterKai…';

/**
 * Say that the app starts, on a line of its own: loading it can take seconds, and a terminal without
 * a word looks broken. Returns what takes the line away again.
 */
export function sayStarting(stdout: OutStream): () => void {
  stdout.write(STARTING);
  return () => void stdout.write('\r\u001b[2K');
}

/** The line printed when `hunterkai` runs without a command where the app cannot open. */
export function plainFallbackHint(reason: string): string {
  return `The interactive app opens when you run hunterkai with no command in a terminal; here ${reason}. Run a command instead, for example: hunterkai scan .`;
}
