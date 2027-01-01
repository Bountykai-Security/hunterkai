/**
 * The parts of a fix note: its advice in one line, what is wrong, how to fix it, and the rest (the
 * examples, and when the finding does not apply).
 *
 * The notes are HunterKai's own text and ship with the package (`chat/fix-notes.ts`); nothing here
 * reads the scanned project. The headings are the ones the engine reads the same notes by
 * (`hunterkai_report::fix_notes`). A part ends every code block it begins, so that a note can never
 * swallow what a hand-over says after it.
 *
 * @module
 */

import { sanitizeMultiline } from '../escape.js';
import { neutraliseQuoteMarkers } from './quote.js';

/** One section of a note. */
export interface AdviceSection {
  readonly heading: string;
  readonly text: string;
}

/** A fix note, taken apart. */
export interface FixAdvice {
  /** The advice in one line, for example "Use bind parameters for SQL". */
  readonly title: string;
  readonly wrong?: string;
  readonly fix?: string;
  /** Every other section, in order. */
  readonly more: readonly AdviceSection[];
}

const WRONG_HEADINGS = ['What is wrong', 'Why'];
const FIX_HEADINGS = ['How to fix', 'Fix'];

/** The code fence that is open after `line`, given the one that was open before it. */
function fenceAfter(line: string, open: string | undefined): string | undefined {
  const mark = /^\s*(`{3,}|~{3,})(.*)$/.exec(line);
  if (mark === null) return open;
  const [, fence = '', rest = ''] = mark;
  if (open === undefined) return fence;
  return fence[0] === open[0] && fence.length >= open.length && rest.trim() === '' ? undefined : open;
}

/** Take a fix note apart. */
export function fixAdvice(note: string): FixAdvice {
  const parts: Array<{ heading: string; lines: string[] }> = [];
  let title: string | undefined;
  let fence: string | undefined;
  for (const line of neutraliseQuoteMarkers(sanitizeMultiline(note)).split('\n')) {
    if (fence === undefined && line.startsWith('## ')) {
      parts.push({ heading: line.slice(3).trim(), lines: [] });
      continue;
    }
    if (fence === undefined && title === undefined && line.startsWith('# ')) title = line.slice(2).trim();
    fence = fenceAfter(line, fence);
    parts.at(-1)?.lines.push(line);
  }
  if (fence !== undefined) parts.at(-1)?.lines.push(fence);
  const sections = parts.map(({ heading, lines }) => ({ heading, text: lines.join('\n').trim() })).filter((part) => part.text !== '');
  const find = (headings: readonly string[]): string | undefined => sections.find((part) => headings.includes(part.heading))?.text;
  const wrong = find(WRONG_HEADINGS);
  const fix = find(FIX_HEADINGS);
  return {
    title: title === undefined || title === '' ? 'Remove the cause' : title,
    ...(wrong === undefined ? {} : { wrong }),
    ...(fix === undefined ? {} : { fix }),
    more: sections.filter((part) => !WRONG_HEADINGS.includes(part.heading) && !FIX_HEADINGS.includes(part.heading)),
  };
}
