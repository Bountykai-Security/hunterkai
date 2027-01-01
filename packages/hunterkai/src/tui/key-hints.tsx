/**
 * The keys a screen understands, written on the screen: each key as a key, and what it does.
 *
 * @module
 */

import { Text } from 'ink';
import type { ReactNode } from 'react';

import { textWidth } from './text-rows.js';
import { theme } from './theme.js';

/** A key and what it does here. */
export interface KeyHint {
  readonly key: string;
  readonly does: string;
  /** Set by [`keyRows`] where room is short: the key is drawn without a column on each side of it. */
  readonly tight?: boolean;
}

/** Between two hints. */
const GAP = '   ';
/** Fewest columns in which a key has room around it. */
const ROOMY_COLUMNS = 72;

/** What stands on a key. */
function cap({ key, tight = false }: KeyHint): string {
  return tight ? key : ` ${key} `;
}

/** Columns that hints take side by side. */
export function hintsWidth(hints: readonly KeyHint[]): number {
  return hints.reduce((used, hint, i) => used + textWidth(`${i > 0 ? GAP : ''}${cap(hint)} ${hint.does}`), 0);
}

/** Hints side by side, on as many rows of `width` columns as they need. A hint is never split. */
function wrapped(hints: readonly KeyHint[], width: number): KeyHint[][] {
  const rows: KeyHint[][] = [];
  for (const hint of hints) {
    const row = rows.at(-1);
    if (row !== undefined && hintsWidth([...row, hint]) <= width) row.push(hint);
    else rows.push([hint]);
  }
  return rows;
}

/**
 * The rows of `hints`, which stand in the order of their importance. When they need more than `maxRows`
 * rows, the least important ones are left out, but never the last: it is the way back.
 */
export function keyRows(hints: readonly KeyHint[], width: number, maxRows = Number.POSITIVE_INFINITY): KeyHint[][] {
  const placed = hints.map((hint) => ({ ...hint, tight: width < ROOMY_COLUMNS }));
  let rows = wrapped(placed, width);
  for (let kept = placed.length - 2; rows.length > maxRows && kept >= 0; kept -= 1) {
    rows = wrapped([...placed.slice(0, kept), ...placed.slice(-1)], width);
  }
  return rows;
}

/** Rows made by [`keyRows`]. */
export function KeyHints({ rows }: { rows: ReadonlyArray<readonly KeyHint[]> }): ReactNode {
  return rows.map((row, r) => (
    <Text key={r} wrap="truncate-end">
      {row.map((hint, i) => (
        <Text key={hint.key}>
          {i > 0 ? GAP : ''}
          <Text {...theme.keyHint}>{cap(hint)}</Text>
          <Text dimColor>{` ${hint.does}`}</Text>
        </Text>
      ))}
    </Text>
  ));
}
