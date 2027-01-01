/**
 * A coloured view of a parsed unified diff: additions green, removals red, hunk headers cyan.
 * Long lines wrap; a row that continues a line starts with a mark, so it cannot pass for a line of
 * its own.
 *
 * @module
 */

import { Box, Text } from 'ink';
import type { ReactNode } from 'react';

import { Rows, reviewRows, type ReviewLine } from './review-screen.js';
import { theme } from './theme.js';
import type { DiffLine, ParsedDiff } from './unified-diff.js';

/** The colour of a diff line: additions green, removals red, hunk headers cyan. */
export function diffLineColour(line: DiffLine): string | undefined {
  switch (line.kind) {
    case 'add':
      return theme.added;
    case 'remove':
      return theme.removed;
    case 'hunk':
      return theme.hunk;
    default:
      return undefined;
  }
}

/** A one-line summary: "+3 −1 in app/db.py". */
export function diffStats(diff: ParsedDiff): string {
  const where = diff.files.length === 0 ? '' : diff.files.length === 1 ? ` in ${diff.files[0]}` : ` in ${diff.files.length} files`;
  return `+${diff.added} −${diff.removed}${where}`;
}

/** The lines of a diff with their styles. */
export function diffReviewLines(diff: ParsedDiff): ReviewLine[] {
  return diff.lines.map((line) => ({
    text: line.text,
    color: diffLineColour(line),
    bold: line.kind === 'file',
    dim: line.kind === 'note',
  }));
}

/** Props of [`DiffView`]. */
export interface DiffViewProps {
  diff: ParsedDiff;
  /** Columns available. */
  width: number;
  /** Most rows shown. */
  maxRows?: number;
}

/** The first `maxRows` rows of a diff, with a note on how many are not shown. */
export function DiffView({ diff, width, maxRows = 400 }: DiffViewProps): ReactNode {
  const rows = reviewRows(diffReviewLines(diff), width);
  const below = Math.max(0, rows.length - maxRows);
  return (
    <Box flexDirection="column">
      <Rows rows={rows.slice(0, maxRows)} />
      {below > 0 ? <Text dimColor>{`… ${below} more row${below === 1 ? '' : 's'}`}</Text> : null}
      {diff.omitted > 0 ? <Text dimColor>{`… ${diff.omitted} more line${diff.omitted === 1 ? '' : 's'} of the change`}</Text> : null}
    </Box>
  );
}
