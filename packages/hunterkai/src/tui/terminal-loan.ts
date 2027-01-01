/**
 * Giving the terminal to a program the app starts, and taking it back.
 *
 * @module
 */

import { setImmediate } from 'node:timers/promises';

/** What of an input stream matters here. */
export interface PausableInput {
  pause(): unknown;
}

/**
 * Run `work` while the terminal belongs to it. `suspend` is Ink's `suspendTerminal`: it erases the
 * frame, leaves raw mode and takes its listener off the input, and does the reverse afterwards.
 *
 * Two things are left to do here. What was said just before is drawn first, because Ink draws
 * nothing while it is suspended. And Node goes on reading a terminal by itself after its last
 * listener is gone, and would swallow keys that are meant for the program, so the input is paused.
 */
export async function lendTerminal<T>(suspend: (callback: () => Promise<void>) => Promise<void>, input: PausableInput, work: () => Promise<T>): Promise<T> {
  await setImmediate();
  let done: { readonly value: T } | undefined;
  await suspend(async () => {
    // The stream notices on its next turn that nobody listens, and only then does a pause reach the terminal.
    await setImmediate();
    input.pause();
    await setImmediate();
    done = { value: await work() };
  });
  if (done === undefined) throw new Error('the terminal was not given up');
  return done.value;
}
