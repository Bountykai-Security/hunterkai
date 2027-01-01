/**
 * What the screens to read have in common: a margin instead of a frame, a head with the claw mark and
 * something small at the right edge, headings, and a line across. The screens that ask something have a
 * frame, so that nobody takes one for the other.
 *
 * Every part says how many rows it takes, because the lists and texts below it scroll.
 *
 * @module
 */

import { Box, Text } from 'ink';
import type { ReactNode } from 'react';

import { CLAW, CLAW_COLUMNS } from './logo.js';
import { FRAME_COLUMNS, readingRows, textWidth } from './text-rows.js';
import { theme } from './theme.js';

/** Fewest rows of a screen with room for empty rows between the parts of what is read, and around all of it. */
export const AIRY_ROWS = 28;
export const MARGIN_ROWS = 14;

/** Props of [`ReadingScreen`]. */
export interface ReadingScreenProps {
  /** Empty rows above and below. */
  margin: number;
  children: ReactNode;
}

/** A screen to read. Its margin at the sides is as wide as a frame would be. */
export function ReadingScreen({ margin, children }: ReadingScreenProps): ReactNode {
  return (
    <Box flexDirection="column" paddingX={FRAME_COLUMNS / 2} paddingY={margin}>
      {children}
    </Box>
  );
}

/** One row of a head: its words, and what stands at the right edge. */
export interface HeadRow {
  readonly words: string;
  readonly aside: string;
  /** Columns between them. */
  readonly gap: number;
}

/** Fewest columns for words that go on below each other beside the right edge. */
const MIN_WORDS_COLUMNS = 30;

/** `words` with `aside` at the right edge of their first row, or on a row of its own where there is no room. */
export function headRows(words: string, aside: string, width: number): HeadRow[] {
  const row = (text: string, right: string): HeadRow => ({ words: text, aside: right, gap: right === '' ? 0 : Math.max(0, width - textWidth(text) - textWidth(right)) });
  if (aside === '') return readingRows(words, width).map((text) => row(text, ''));
  const beside = width - textWidth(aside) - 2;
  if (textWidth(words) <= beside || beside >= MIN_WORDS_COLUMNS) return readingRows(words, beside).map((text, i) => row(text, i === 0 ? aside : ''));
  return [...readingRows(words, width).map((text) => row(text, '')), row('', aside)];
}

/** `aside` where it stands beside `words` on one row of a screen `width` columns wide, and nothing where it would cost one. */
export function whereItFits(aside: string, words: string, width: number): string {
  return CLAW_COLUMNS + textWidth(words) + 2 + textWidth(aside) <= width ? aside : '';
}

/** The rows of a heading with the claw mark before it, on a screen `width` columns wide. */
export function headingRows(words: string, aside: string, width: number): HeadRow[] {
  return headRows(words, aside, width - CLAW_COLUMNS);
}

/** Rows made by [`headingRows`]. */
export function HeadingLines({ rows }: { rows: readonly HeadRow[] }): ReactNode {
  return rows.map(({ words, aside, gap }, i) => (
    <Text key={i} wrap="truncate-end">
      <Text bold color={theme.brand}>
        {(i === 0 ? CLAW : '').padEnd(CLAW_COLUMNS)}
      </Text>
      <Text bold>{words}</Text>
      {' '.repeat(gap)}
      <Text dimColor>{aside}</Text>
    </Text>
  ));
}

/** A line across the screen, with `words` near its end. */
export function Rule({ width, words }: { width: number; words: string }): ReactNode {
  const said = ` ${words} `;
  const after = 1;
  return (
    <Text wrap="truncate-end">
      <Text color={theme.muted} aria-hidden>
        {'─'.repeat(Math.max(0, width - textWidth(said) - after))}
      </Text>
      <Text dimColor>{said}</Text>
      <Text color={theme.muted} aria-hidden>
        {'─'.repeat(after)}
      </Text>
    </Text>
  );
}
