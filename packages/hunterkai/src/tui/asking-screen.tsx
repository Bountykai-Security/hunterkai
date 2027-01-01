/**
 * What the screens that ask something have in common: a frame, and the question with the keys that answer
 * it. A yellow frame says that a yes changes, sends or starts something. The screens to read have no frame.
 *
 * @module
 */

import { Box, Text } from 'ink';
import type { ReactNode } from 'react';

import { KeyHints, hintsWidth, keyRows, type KeyHint } from './key-hints.js';
import { readingRows, textWidth } from './text-rows.js';
import { theme } from './theme.js';

/** The frame. `acts`: a yes to the question in it has consequences. */
export function AskingFrame({ acts = false, children }: { acts?: boolean; children: ReactNode }): ReactNode {
  return (
    <Box flexDirection="column" borderStyle="round" borderColor={acts ? theme.warning : theme.muted} paddingX={1}>
      {children}
    </Box>
  );
}

/** Between a question and the keys on its row. */
const GAP = '  ';

/** How a question and the keys that answer it stand on the rows of a frame. */
export interface AskedRows {
  readonly question: readonly string[];
  readonly keys: ReadonlyArray<readonly KeyHint[]>;
  /** The keys in words, where one of them and what it does is wider than a row. */
  readonly words: readonly string[];
  /** The keys stand beside the question. */
  readonly beside: boolean;
  /** Rows of all of it. */
  readonly height: number;
}

/** The rows of `question` and its `keys` at `width`. */
export function askedRows(question: string, keys: readonly KeyHint[], width: number): AskedRows {
  const asked = readingRows(question, width);
  const placed = keyRows(keys, width);
  if (placed.some((row) => hintsWidth(row) > width)) {
    const words = readingRows(keys.map(({ key, does }) => `${key} ${does}`).join(' · '), width);
    return { question: asked, keys: [], words, beside: false, height: asked.length + words.length };
  }
  const beside = placed.length === 1 && textWidth(question + GAP) + hintsWidth(placed[0] ?? []) <= width;
  return { question: asked, keys: placed, words: [], beside, height: beside ? 1 : asked.length + placed.length };
}

/** Rows made by [`askedRows`]. `answered`: it is being done, and no key counts any more. */
export function Asked({ rows: { question, keys, words, beside }, answered }: { rows: AskedRows; answered: boolean }): ReactNode {
  return (
    <Box flexDirection={beside ? 'row' : 'column'} columnGap={GAP.length}>
      <Text bold color={theme.warning}>
        {question.join('\n')}
      </Text>
      {answered ? (
        <Text>…</Text>
      ) : (
        <Box flexDirection="column">
          <KeyHints rows={keys} />
          {words.length > 0 ? <Text>{words.join('\n')}</Text> : null}
        </Box>
      )}
    </Box>
  );
}
