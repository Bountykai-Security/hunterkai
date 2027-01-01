/**
 * Making text safe to show in the interactive app.
 *
 * Everything the app did not write itself (repository paths, symbols and snippets, engine text,
 * model output, error messages that quote any of these) goes through one of these functions
 * before it reaches a `<Text>`. Terminal escape sequences are removed whole, so a string can never
 * move the cursor, change colours, set the window title or write a hyperlink. Every other control,
 * bidirectional, zero-width or line-separator character becomes a visible `\u{...}` escape, so a
 * reader sees that something hidden was there instead of being misled by it.
 *
 * @module
 */

/**
 * Terminal escape sequences: CSI (`ESC [` or the 8-bit `0x9b`), OSC (`ESC ]` up to BEL or ST, or
 * to the end of the text when unterminated), DCS/SOS/PM/APC strings, and two-character `ESC x`
 * sequences.
 */
const ESCAPE_SEQUENCE =
  /(?:\u001b\[|\u009b)[0-?]*[ -/]*[@-~]?|(?:\u001b\]|\u009d)[^\u0007\u001b\u009c]*(?:\u0007|\u001b\\|\u009c)?|(?:\u001b[PX^_]|[\u0090\u0098\u009e\u009f])[^\u001b\u009c]*(?:\u001b\\|\u009c)?|\u001b[ -~]?/g;

/** Control (C0, DEL, C1), format (bidirectional controls, zero-width, tags) and separator characters. */
const UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

/** The same, but keeping newlines (for multi-line blocks). */
const UNSAFE_EXCEPT_NEWLINE = /(?!\n)[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

/**
 * Characters that draw nothing or a blank although they are not white space: the default-ignorable
 * characters of Unicode (fillers, joiners, variation selectors) and the empty Braille pattern.
 */
const DRAWS_NOTHING = /[\p{Default_Ignorable_Code_Point}\u2800]/gu;

/** Longest single line shown by default. */
export const MAX_LINE_CHARS = 2000;
/** Longest block shown by default. */
export const MAX_BLOCK_CHARS = 200_000;
/** Most lines of one block shown by default. */
export const MAX_BLOCK_LINES = 5000;

function visible(ch: string): string {
  return `\\u{${(ch.codePointAt(0) ?? 0).toString(16)}}`;
}

/** Remove terminal escape sequences, keeping the text around them. */
export function stripEscapeSequences(text: string): string {
  return text.replace(ESCAPE_SEQUENCE, '');
}

/**
 * One line of untrusted text, safe to show: escape sequences removed, tabs as spaces, and every
 * other unsafe character (newlines included) as a visible escape. Cut to `maxChars` with a marker.
 * Values that are not strings show as an empty string.
 */
export function displayLine(text: unknown, maxChars = MAX_LINE_CHARS): string {
  if (typeof text !== 'string') return '';
  // Cut very long input before the regular expressions run over it.
  const bounded = text.length > maxChars * 4 + 64 ? text.slice(0, maxChars * 4 + 64) : text;
  const safe = stripEscapeSequences(bounded).replace(/\t/g, '  ').replace(UNSAFE, visible);
  const chars = [...safe];
  if (chars.length <= maxChars && bounded.length === text.length) return safe;
  const kept = chars.slice(0, maxChars).join('');
  return `${kept}… [cut]`;
}

/**
 * A block of untrusted multi-line text, safe to show: `\r\n` and lone `\r` become `\n`, escape
 * sequences are removed, tabs become four spaces, other unsafe characters become visible escapes.
 * Cut to `maxChars` characters and `maxLines` lines, with a marker saying how much was left out.
 */
export function displayBlock(text: unknown, maxChars = MAX_BLOCK_CHARS, maxLines = MAX_BLOCK_LINES): string {
  if (typeof text !== 'string') return '';
  let cut = false;
  let bounded = text;
  if (bounded.length > maxChars) {
    bounded = bounded.slice(0, maxChars);
    cut = true;
  }
  const normalised = stripEscapeSequences(bounded.replace(/\r\n?/g, '\n'))
    .replace(/\t/g, '    ')
    .replace(UNSAFE_EXCEPT_NEWLINE, visible);
  let lines = normalised.split('\n');
  if (lines.length > maxLines) {
    lines = lines.slice(0, maxLines);
    cut = true;
  }
  const body = lines.join('\n');
  return cut ? `${body}\n… [cut: the text was longer than the app shows]` : body;
}

/**
 * One line of untrusted text that the user is asked to approve: nothing is removed and nothing is
 * cut. Tabs show as spaces; every control, format and separator character, and every character
 * that draws nothing, shows as a visible escape.
 */
export function reviewLine(text: string): string {
  return text.replace(/\t/g, '  ').replace(UNSAFE, visible).replace(DRAWS_NOTHING, visible);
}

/** One unsafe character other than a newline (no `g` flag, so `test` keeps no state). */
const ANY_UNSAFE_EXCEPT_NEWLINE = /(?!\n)[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

/** True when `text` holds nothing a terminal would treat specially except newlines. */
export function isDisplaySafe(text: string): boolean {
  return !ANY_UNSAFE_EXCEPT_NEWLINE.test(text);
}
