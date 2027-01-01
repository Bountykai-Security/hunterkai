/**
 * The section of HunterKai in a text that belongs to a person: the text with it, and without it.
 *
 * Everything outside the section stays as it is, to the byte: line ends, a byte order mark, trailing
 * spaces, a last line without an end. What comes with the section is one line end before it, and one
 * after it when the text ended with one. By that the section can be taken out again and leaves what was
 * there before, and a section with nothing before it is one that HunterKai made the file for.
 *
 * @module
 */

import { RULE_BEGIN, RULE_END, isAgentRule } from './text.js';

/** Why a text is left alone: its marks do not say where the section is. The words go on from the name of the file. */
export interface UnclearMarks {
  readonly unclear: string;
}

/** A text with the section in it. */
export interface WithSection {
  readonly text: string;
  readonly change: 'create' | 'add' | 'replace' | 'none';
  /** Between the marks stood something else than a text of HunterKai, and it is gone here. */
  readonly unknownLines: boolean;
}

/** A text without the section; `rest` is missing when nothing else was in it. */
export interface WithoutSection {
  readonly rest?: string;
  /** Between the marks stood something else than a text of HunterKai, and it is gone here. */
  readonly unknownLines: boolean;
}

const BYTE_ORDER_MARK = '\uFEFF';

function countOf(part: string, text: string): number {
  return text.split(part).length - 1;
}

/** True when `mark` is all there is on its line; spaces after it do not count. */
function isOwnLine(text: string, at: number, mark: string): boolean {
  return (at === 0 || text[at - 1] === '\n') && /^[ \t]*(?:\r?\n|$)/.test(text.slice(at + mark.length));
}

/** From the first mark to the end of the last one; `undefined` when there is no mark. */
function findSection(text: string): { start: number; end: number } | UnclearMarks | undefined {
  const [begins, ends] = [countOf(RULE_BEGIN, text), countOf(RULE_END, text)];
  if (begins === 0 && ends === 0) return undefined;
  if (begins === 0 || ends === 0) return { unclear: "has only one of the two marks around HunterKai's section" };
  if (begins > 1 || ends > 1) return { unclear: "has the marks around HunterKai's section more than once" };
  const [start, last] = [text.indexOf(RULE_BEGIN), text.indexOf(RULE_END)];
  if (last < start || !isOwnLine(text, start, RULE_BEGIN) || !isOwnLine(text, last, RULE_END)) {
    return { unclear: "has the marks around HunterKai's section in the wrong order, or inside other text" };
  }
  return { start, end: last + RULE_END.length };
}

/** The section as HunterKai wrote it: Git and editors can change its line ends. */
function sectionIn(text: string, { start, end }: { start: number; end: number }): string {
  return text.slice(start, end).replaceAll('\r\n', '\n');
}

/** The byte order mark of a text, if it has one, and what follows. */
function withoutByteOrderMark(text: string): [mark: string, body: string] {
  return text.startsWith(BYTE_ORDER_MARK) ? [BYTE_ORDER_MARK, text.slice(1)] : ['', text];
}

/**
 * Put `section` into a text, at its end or in the place of an earlier one, with the line ends the text
 * has. `existing` is `undefined` when there is no file.
 */
export function withSection(existing: string | undefined, section: string): WithSection | UnclearMarks {
  if (existing === undefined) return { text: `${section}\n`, change: 'create', unknownLines: false };
  const [mark, body] = withoutByteOrderMark(existing);
  const found = findSection(body);
  if (found !== undefined && 'unclear' in found) return found;
  // After a last carriage return, a line feed alone would become one line end with it.
  const lineEnd = body.endsWith('\r') ? '\r\n' : (/\r?\n/.exec(body)?.[0] ?? '\n');
  const own = section.replaceAll('\n', lineEnd);
  if (found === undefined) return { text: `${existing}${lineEnd}${own}${body.endsWith('\n') ? lineEnd : ''}`, change: 'add', unknownLines: false };
  const earlier = sectionIn(body, found);
  if (earlier === section) return { text: existing, change: 'none', unknownLines: false };
  return { text: `${mark}${body.slice(0, found.start)}${own}${body.slice(found.end)}`, change: 'replace', unknownLines: !isAgentRule(earlier) };
}

/** Take the section out of a text; `undefined` when it has none. */
export function withoutSection(existing: string): WithoutSection | UnclearMarks | undefined {
  const [mark, body] = withoutByteOrderMark(existing);
  const found = findSection(body);
  if (found === undefined || 'unclear' in found) return found;
  const before = body.slice(0, found.start);
  const ownEnd = /^[ \t]*(?:\r?\n)?/.exec(body.slice(found.end))?.[0] ?? '';
  const after = body.slice(found.end + ownEnd.length);
  const unknownLines = !isAgentRule(sectionIn(body, found));
  if (before === '' && after.trim() === '') return { unknownLines };
  // The line end before the section came with it, unless it is the only one there and a line needs it.
  const came = after === '' && !ownEnd.endsWith('\n') ? /\r?\n$/ : /(?<=^|\n)\r?\n$/;
  return { rest: `${mark}${before.replace(came, '')}${after}`, unknownLines };
}
