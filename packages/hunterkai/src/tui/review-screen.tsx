/**
 * A screen that asks for a decision about text the user has to see in full: a proposed change, or
 * a request to a model.
 *
 * Every line is split into the rows it takes at the current width, so nothing runs past the right
 * edge, and the answers that say yes count only after every row was on screen. A row counts once
 * the frame that holds it was written to the terminal, and no key moves past the first row that was
 * not: page keys that arrive together, or faster than frames are written, skip nothing. Changing
 * the width splits the lines anew and starts from the top. Saying no always works.
 *
 * @module
 */

import { Box, Text, useApp, useInput } from 'ink';
import { useLayoutEffect, useRef, useState, type ReactNode } from 'react';

import { Asked, AskingFrame, askedRows } from './asking-screen.js';
import type { KeyHint } from './key-hints.js';
import { HeadingLines, headingRows } from './reading-screen.js';
import { FRAME_COLUMNS, MIN_ROW_WIDTH, exactRows, readingRows, textWidth } from './text-rows.js';
import { theme } from './theme.js';

/** One row or line of a review, with its style. The text is escaped. */
export interface ReviewLine {
  text: string;
  color?: string | undefined;
  bold?: boolean;
  dim?: boolean;
  /** The app's own sentence: its rows break between words. */
  prose?: boolean;
}

/** The rows of `lines` at `width`, every character kept (of the app's own sentences, every word). */
export function reviewRows(lines: readonly ReviewLine[], width: number): ReviewLine[] {
  return lines.flatMap((line) => (line.prose ? readingRows(line.text, width) : exactRows(line.text, width)).map((text) => ({ ...line, text })));
}

/** Rows, one below the other. */
export function Rows({ rows }: { rows: readonly ReviewLine[] }): ReactNode {
  return rows.map((row, i) => (
    <Text key={i} color={row.color} bold={row.bold === true} dimColor={row.dim === true} wrap="hard">
      {row.text.length === 0 ? ' ' : row.text}
    </Text>
  ));
}

/** Fewest rows of the text worth showing at a time. */
const MIN_WINDOW = 3;

/** Props of [`ReviewScreen`]. */
export interface ReviewScreenProps {
  title: string;
  /** What the user has to see. */
  lines: readonly ReviewLine[];
  question: string;
  /** The keys that answer, and what each does. */
  keys: readonly KeyHint[];
  /** An answer was given, so that no key counts any more. */
  answered?: boolean;
  /** Lower-case letters that say yes: they count only after every row was on screen. */
  yesKeys: string;
  /** Lower-case letters that always count. */
  otherKeys: string;
  /** A letter of `yesKeys` or `otherKeys` that counts, or Esc. */
  onKey: (key: string) => void;
  /** The size of the terminal in columns, and the rows this screen may take. */
  columns: number;
  height: number;
  isActive?: boolean;
}

/** Where the user is in the text, and at which width that was. */
interface Position {
  width: number;
  offset: number;
  /** How many rows, counted from the first and without a gap, were on screen. */
  shown: number;
  /** The user tried to say yes before that. */
  early: boolean;
}

/** The screen. */
export function ReviewScreen(props: ReviewScreenProps): ReactNode {
  const { title, lines, question, keys, yesKeys, otherKeys, onKey, columns, height, answered = false, isActive = true } = props;
  const width = Math.max(MIN_ROW_WIDTH, columns - FRAME_COLUMNS);
  const titleRows = headingRows(title, '', width);
  const asked = askedRows(question, keys, width);
  // The border takes two rows, and the line about the position one.
  const window = height - 3 - titleRows.length - asked.height;
  const fits = window >= MIN_WINDOW && columns - FRAME_COLUMNS >= MIN_ROW_WIDTH;
  const rows = reviewRows(lines, width);
  const last = Math.max(0, rows.length - Math.max(1, window));

  const { waitUntilRenderFlush } = useApp();
  const top: Position = { width, offset: 0, shown: 0, early: false };
  const [saved, setSaved] = useState(top);
  /** A position at another width means nothing at this one. */
  const here = (position: Position): Position => (position.width === width ? position : top);
  // The position as it is now: a key can arrive before the render that shows the change before it.
  const latest = useRef(saved);
  const put = (change: (from: Position) => Position): void => {
    latest.current = change(here(latest.current));
    setSaved(latest.current);
  };
  const position = here(saved);
  const offset = Math.min(position.offset, last);
  const read = position.shown >= rows.length;
  const end = Math.min(rows.length, offset + window);
  const addsRows = fits && offset <= position.shown && end > position.shown;
  // A layout effect, because its cleanup runs before the terminal can get a frame with other rows.
  useLayoutEffect(() => {
    if (!addsRows) return undefined;
    let onDisplay = true;
    void waitUntilRenderFlush().then(() => {
      if (onDisplay) put((from) => ({ ...from, shown: Math.max(from.shown, end), early: false }));
    });
    return () => {
      onDisplay = false;
    };
  }, [addsRows, end, width, waitUntilRenderFlush]);

  const move = (by: number): void => {
    put((from) => ({ ...from, offset: Math.max(0, Math.min(Math.min(from.offset, last) + by, from.shown, last)), early: false }));
  };

  useInput(
    (input, key) => {
      const letter = input.toLowerCase();
      if (key.escape) onKey('escape');
      // Ctrl+A is not an "a": a key with a modifier answers nothing.
      else if (key.ctrl || key.meta) return;
      else if (letter.length === 1 && yesKeys.includes(letter)) {
        if (here(latest.current).shown >= rows.length) onKey(letter);
        else put((from) => ({ ...from, early: true }));
      } else if (letter.length === 1 && otherKeys.includes(letter)) onKey(letter);
      else if (!fits) return;
      else if (key.downArrow || input === 'j') move(1);
      else if (key.upArrow || input === 'k') move(-1);
      else if (key.pageDown || input === ' ') move(window);
      else if (key.pageUp) move(-window);
    },
    { isActive },
  );

  if (!fits) {
    return (
      <Box flexDirection="column">
        <Text color={theme.warning}>This window is too small to show what you are asked about.</Text>
        <Text>Make it larger to read it. n or Esc says no.</Text>
      </Box>
    );
  }
  const visible = rows.slice(offset, offset + window);
  const place = `rows ${offset + 1}-${offset + visible.length} of ${rows.length}`;
  const more = `${place} · more: ↓ PgDn`;
  const moreInFull = `${more} · a yes counts after the last row`;
  const where = read ? `${place} · ↑↓ PgUp PgDn` : textWidth(moreInFull) <= width ? moreInFull : more;
  return (
    <AskingFrame acts>
      <HeadingLines rows={titleRows} />
      <Rows rows={visible} />
      {position.early ? (
        <Text color={theme.warning} wrap="truncate-end">
          Read to the last row first: ↓ PgDn
        </Text>
      ) : last > 0 ? (
        <Text dimColor wrap="truncate-end">
          {where}
        </Text>
      ) : null}
      <Asked rows={asked} answered={answered} />
    </AskingFrame>
  );
}
