/**
 * A yes/no question about something the app is about to change, with the exact list of what
 * would change. Only `y` says yes; `n` and Esc say no. Every other key, Enter too, changes nothing and
 * is told so. In a window without room for all of it, the text scrolls, and a yes counts only after its
 * last row: nobody says yes to something that was not on the screen.
 *
 * @module
 */

import { Text } from 'ink';
import { useState, type ReactNode } from 'react';

import type { ConfirmReview } from './app-controller.js';
import { Asked, AskingFrame, askedRows } from './asking-screen.js';
import type { KeyHint } from './key-hints.js';
import { HeadingLines, headingRows } from './reading-screen.js';
import { ReviewScreen } from './review-screen.js';
import { FRAME_COLUMNS, MIN_ROW_WIDTH, readingRows } from './text-rows.js';
import { ONLY_YES_OR_NO, Words, useYesNo } from './widgets.js';

/** Props of [`ConfirmPrompt`]. */
export interface ConfirmPromptProps {
  review: ConfirmReview;
  /** The size of the terminal in columns, and the rows this screen may take. */
  columns: number;
  height: number;
  onAnswer: (yes: boolean) => void;
  isActive?: boolean;
}

/** The question screen. */
export function ConfirmPrompt({ review, columns, height, onAnswer, isActive = true }: ConfirmPromptProps): ReactNode {
  const width = Math.max(MIN_ROW_WIDTH, columns - FRAME_COLUMNS);
  const [answered, setAnswered] = useState(false);
  const [unclear, setUnclear] = useState(false);
  const answer = (yes: boolean): void => {
    if (answered) return;
    setAnswered(true);
    onAnswer(yes);
  };
  const lines = review.lines.flatMap((line) => line.split('\n'));
  const keys: KeyHint[] = [{ key: 'y', does: review.yes }, { key: 'n', does: review.no }];
  const title = headingRows(review.title, '', width);
  const asked = askedRows(review.question, keys, width);
  const rowsOf = (text: string): number => readingRows(text, width).length;
  // The border takes two rows, and what is said after another key has its row from the start.
  const needed = 2 + title.length + lines.reduce((rows, line) => rows + rowsOf(line), 0) + asked.height + rowsOf(ONLY_YES_OR_NO);
  const whole = needed <= height;
  /** Room for an empty row below the title and one above the question. */
  const airy = needed + 2 <= height;
  useYesNo(answer, isActive && !answered && whole, () => setUnclear(true));
  if (!whole) {
    return (
      <ReviewScreen
        // What was read of one question says nothing about another one.
        key={[review.title, ...lines].join('\n')}
        title={review.title}
        lines={lines.map((text) => ({ text, prose: true }))}
        question={review.question}
        keys={keys}
        answered={answered}
        yesKeys="y"
        otherKeys="n"
        onKey={(key) => answer(key === 'y')}
        columns={columns}
        height={height}
        isActive={isActive && !answered}
      />
    );
  }
  return (
    <AskingFrame acts>
      <HeadingLines rows={title} />
      {airy ? <Text> </Text> : null}
      {lines.map((line, index) => (
        <Words key={index}>{line}</Words>
      ))}
      {airy ? <Text> </Text> : null}
      <Asked rows={asked} answered={answered} />
      {unclear && !answered ? <Words>{ONLY_YES_OR_NO}</Words> : null}
    </AskingFrame>
  );
}
