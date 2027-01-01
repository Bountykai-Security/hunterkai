/**
 * A whole screen after the window was made narrower.
 *
 * Most terminals break the rows that are on the screen when the window gets narrower. The app's last
 * frame then takes more rows than it was drawn with, and Ink, which erases as many as it drew, would
 * leave the top of it above the next one. So what is visible is erased first. Many terminals keep it
 * in their scrollback, and the results are one key away.
 *
 * @module
 */

/** Erase what is visible and go to the first row. The scrollback stays. */
const ERASE_VISIBLE = '\u001b[2J\u001b[H';

/** A terminal that says how wide it is, as `process.stdout` does. */
export interface ResizableTerminal {
  readonly columns?: number | undefined;
  write(text: string): unknown;
  prependListener(event: 'resize', listener: () => void): unknown;
  off(event: 'resize', listener: () => void): unknown;
}

/**
 * Erase the screen before Ink draws on a narrower window. `isOurs` says whether the app draws on the
 * terminal now, and not a program that has it for a while. Returns what stops it.
 */
export function eraseWhenNarrower(stdout: ResizableTerminal, isOurs: () => boolean): () => void {
  let columns = stdout.columns ?? 0;
  const resized = (): void => {
    const before = columns;
    columns = stdout.columns ?? 0;
    if (columns < before && isOurs()) stdout.write(ERASE_VISIBLE);
  };
  // Before Ink's own listener, which draws.
  stdout.prependListener('resize', resized);
  return () => void stdout.off('resize', resized);
}
