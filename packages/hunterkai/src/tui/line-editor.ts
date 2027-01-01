/**
 * The editing model behind the app's text fields: a value and a cursor, changed by pure
 * functions. Positions count Unicode code points, so the cursor never splits a surrogate pair.
 *
 * @module
 */

import type { Key } from 'ink';

import { stripEscapeSequences } from './sanitize.js';

/** A field's text and cursor position (in code points, `0..length`). */
export interface EditState {
  value: string;
  cursor: number;
}

/** An empty field. */
export const EMPTY_EDIT: EditState = { value: '', cursor: 0 };

/** A field holding `value` with the cursor at its end. */
export function editAtEnd(value: string): EditState {
  return { value, cursor: [...value].length };
}

/** Characters a typed or pasted chunk may not insert: controls other than newline and tab. */
const NOT_INSERTABLE = /(?![\n\t])[\p{Cc}\p{Zl}\p{Zp}]/gu;

/**
 * Clean typed or pasted text before inserting it: escape sequences removed, `\r\n` and `\r` as
 * newlines (or spaces in a single-line field), tabs as spaces, other control characters dropped.
 */
export function cleanInsert(text: string, multiline: boolean): string {
  const lines = stripEscapeSequences(text).replace(/\r\n?/g, '\n').replace(/\t/g, '  ');
  const flat = multiline ? lines : lines.replace(/\n/g, ' ');
  return flat.replace(NOT_INSERTABLE, '');
}

/**
 * Split a chunk of typed input at every Enter in it. Fast typing, a slow connection or a script can
 * deliver text and the Enter that follows it as one chunk; pasted text comes apart from this,
 * marked by the terminal. `['text']` holds no Enter, `['text', '']` one after the text.
 */
export function splitAtEnter(input: string): string[] {
  return input.split(/\r\n?|\n/);
}

/** True for Enter, also when several arrive as one chunk. */
export function isEnter(input: string, key: Key): boolean {
  return key.return || /^[\r\n]+$/.test(input);
}

/** Insert `text` at the cursor, keeping the value within `maxChars` code points. */
export function insertText(state: EditState, text: string, maxChars: number): EditState {
  const chars = [...state.value];
  const room = Math.max(0, maxChars - chars.length);
  const added = [...text].slice(0, room);
  if (added.length === 0) return state;
  chars.splice(state.cursor, 0, ...added);
  return { value: chars.join(''), cursor: state.cursor + added.length };
}

/** Delete the character before the cursor. */
export function deleteBackward(state: EditState): EditState {
  if (state.cursor === 0) return state;
  const chars = [...state.value];
  chars.splice(state.cursor - 1, 1);
  return { value: chars.join(''), cursor: state.cursor - 1 };
}

/** Delete the character under the cursor. */
export function deleteForward(state: EditState): EditState {
  const chars = [...state.value];
  if (state.cursor >= chars.length) return state;
  chars.splice(state.cursor, 1);
  return { value: chars.join(''), cursor: state.cursor };
}

/** Delete the word before the cursor (and the spaces after it). */
export function deleteWordBackward(state: EditState): EditState {
  const chars = [...state.value];
  let start = state.cursor;
  while (start > 0 && /\s/.test(chars[start - 1] ?? '')) start -= 1;
  while (start > 0 && !/\s/.test(chars[start - 1] ?? '')) start -= 1;
  chars.splice(start, state.cursor - start);
  return { value: chars.join(''), cursor: start };
}

/** Delete everything before the cursor. */
export function deleteToStart(state: EditState): EditState {
  const chars = [...state.value];
  return { value: chars.slice(state.cursor).join(''), cursor: 0 };
}

/** Move the cursor by `delta`, clamped to the value. */
export function moveCursor(state: EditState, delta: number): EditState {
  const length = [...state.value].length;
  return { value: state.value, cursor: Math.min(length, Math.max(0, state.cursor + delta)) };
}

/** Move the cursor to the start or the end. */
export function moveCursorTo(state: EditState, where: 'start' | 'end'): EditState {
  return { value: state.value, cursor: where === 'start' ? 0 : [...state.value].length };
}

/**
 * Apply one key press to a field. Returns the new state, or `undefined` when the key is not an
 * editing key (Enter, Escape, Tab, arrows up and down are left to the caller).
 */
export function applyEditKey(
  state: EditState,
  input: string,
  key: Partial<Key>,
  options: { maxChars: number; multiline: boolean },
): EditState | undefined {
  if (key.return || key.escape || key.tab || key.upArrow || key.downArrow || key.pageUp || key.pageDown) return undefined;
  if (key.leftArrow) return moveCursor(state, -1);
  if (key.rightArrow) return moveCursor(state, 1);
  if (key.home) return moveCursorTo(state, 'start');
  if (key.end) return moveCursorTo(state, 'end');
  if (key.backspace) return deleteBackward(state);
  if (key.delete) return deleteForward(state);
  if (key.ctrl) {
    switch (input) {
      case 'a':
        return moveCursorTo(state, 'start');
      case 'e':
        return moveCursorTo(state, 'end');
      case 'b':
        return moveCursor(state, -1);
      case 'f':
        return moveCursor(state, 1);
      case 'u':
        return deleteToStart(state);
      case 'w':
        return deleteWordBackward(state);
      case 'd':
        return deleteForward(state);
      case 'h':
        return deleteBackward(state);
      default:
        return undefined;
    }
  }
  if (key.meta) return undefined;
  const text = cleanInsert(input, options.multiline);
  if (text.length === 0) return undefined;
  return insertText(state, text, options.maxChars);
}
