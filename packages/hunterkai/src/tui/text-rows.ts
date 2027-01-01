/**
 * Splitting text into terminal rows, for the screens that must know how many rows they take: a
 * screen the user has to read to its end, and the lists and details that scroll.
 *
 * Widths are never underestimated: a character whose width depends on the terminal counts as two
 * columns. A row made here therefore always fits the width it was made for, so nothing the
 * terminal does with it can hide its end or change the number of rows.
 *
 * @module
 */

/** What a row that continues the line above it starts with, where a reader must see the difference. */
export const CONTINUATION_MARK = '» ';

/** Narrowest width text is split to; below it a screen says that the terminal is too small. */
export const MIN_ROW_WIDTH = 8;

/** Columns that a border and one column of padding on each side take from a boxed screen. */
export const FRAME_COLUMNS = 4;

/** Most columns the character `ch` can take. */
function charWidth(ch: string): number {
  const cp = ch.codePointAt(0) ?? 0;
  // Latin, Greek, Cyrillic and Armenian letters take one column everywhere.
  return cp < 0x300 || (cp >= 0x370 && cp < 0x590) ? 1 : 2;
}

/** Most columns `text` can take on one row. */
export function textWidth(text: string): number {
  let width = 0;
  for (const ch of text) width += charWidth(ch);
  return width;
}

/** The longest start of `chars` from `from` that fits `width`, at least one character. */
function fitting(chars: readonly string[], from: number, width: number): number {
  let used = 0;
  let end = from;
  while (end < chars.length) {
    used += charWidth(chars[end] ?? '');
    if (used > width && end > from) break;
    end += 1;
  }
  return end;
}

/**
 * Split one line into rows of at most `width` columns, keeping every character, white space
 * included. Every row after the first starts with `mark`.
 */
export function exactRows(line: string, width: number, mark = CONTINUATION_MARK): string[] {
  const limit = Math.max(MIN_ROW_WIDTH, width);
  const chars = [...line];
  const rows: string[] = [];
  let at = 0;
  do {
    const lead = rows.length === 0 ? '' : mark;
    const end = fitting(chars, at, limit - textWidth(lead));
    rows.push(lead + chars.slice(at, end).join(''));
    at = end;
  } while (at < chars.length);
  return rows;
}

/**
 * Split one line into rows of at most `width` columns for reading: at a space where there is one,
 * inside a word only when the word is longer than a row. Rows after the first start with `indent`.
 */
export function readingRows(line: string, width: number, indent = ''): string[] {
  const limit = Math.max(MIN_ROW_WIDTH, width);
  const lead = textWidth(indent) > limit - MIN_ROW_WIDTH ? '' : indent;
  const chars = [...line];
  const rows: string[] = [];
  let at = 0;
  do {
    const start = rows.length === 0 ? '' : lead;
    let end = fitting(chars, at, limit - textWidth(start));
    if (end < chars.length) {
      // Break after the last word that fits, unless only the line's own indentation comes before it.
      let space = chars[end] === ' ' ? end : chars.lastIndexOf(' ', end - 1);
      while (space > at && chars[space - 1] === ' ') space -= 1;
      if (space > at && chars.slice(at, space).some((ch) => ch !== ' ')) end = space;
    }
    rows.push(start + chars.slice(at, end).join(''));
    at = end;
    if (at < chars.length) while (chars[at] === ' ') at += 1;
  } while (at < chars.length);
  return rows;
}

/** `text` on rows of at most `width` columns that end between words, so that every row begins with one. */
export function onRows(text: string, width: number): string {
  return text
    .split('\n')
    .flatMap((line) => readingRows(line, width))
    .join('\n');
}
