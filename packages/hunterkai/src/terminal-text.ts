/**
 * Report text on a terminal. A terminal cuts a line that is longer than its window wherever the
 * window ends, mostly in the middle of a word. These functions break such a line between words
 * instead, and first undo the line breaks that a fix note already has. What a person copies, the code
 * of an example or a command, gets no line break: a terminal takes back only its own.
 *
 * Only a terminal gets the result: what goes to a pipe or a file stays as it was rendered.
 *
 * @module
 */

import { textWidth } from './tui/text-rows.js';

/** The narrowest window that lines are broken for. A terminal that does not say its width counts as narrower. */
export const NARROWEST_WINDOW = 20;

/** A change of colour or weight. It takes no column. */
const STYLE = /\u001b\[[\d;]*m/g;

/** What stands before the words of a line: its indentation, and the id of a finding, the mark of a list item or the bar of quoted code. */
const LEAD = /^(?:\s|\u001b\[[\d;]*m)*(?:HK-\d+ +|\d+\. +|- +|│ )?/;

/** The line that begins or ends the code of an example in a fix note. */
const FENCE = /^ *```\w*$/;

/**
 * A part of a line that is never broken, after the spaces before it: a word, or a command of
 * HunterKai, in backticks or as the next step of a report.
 */
const PIECE = /( *)([^ `]*`hunterkai [^`]+`[^ ]*|(?<=^Next: )hunterkai .+|[^ ]+)/g;

/** Most columns that `text` takes, a tab counted as the widest it can be. */
function columnsOf(text: string): number {
  return textWidth(text.replace(STYLE, '').replace(/\t/g, ' '.repeat(8)));
}

/** One line on rows of at most `columns` columns. A [`PIECE`] that is longer than a row stays whole. */
function wrapLine(line: string, columns: number): string {
  if (columnsOf(line) <= columns) return line;
  const lead = LEAD.exec(line)?.[0] ?? '';
  // Further rows begin below the first word, and quoted code keeps its bar.
  let below = lead.replace(STYLE, '').replace(/[^\s│]/g, ' ');
  if (columnsOf(below) > columns >> 1) below = ' '.repeat(columns >> 1);
  const rows: string[] = [];
  let row = lead;
  let used = columnsOf(lead);
  let empty = true;
  for (const [, gap = '', word = ''] of line.slice(lead.length).matchAll(PIECE)) {
    if (!empty && used + gap.length + columnsOf(word) > columns) {
      rows.push(row);
      row = below + word;
      used = columnsOf(row);
    } else {
      row += gap + word;
      used += gap.length + columnsOf(word);
    }
    empty = false;
  }
  rows.push(row);
  return rows.join('\n');
}

/** `text` with every line that is wider than `columns` broken between words, except the code of an example. */
export function wrapLines(text: string, columns: number): string {
  let inCode = false;
  return text
    .split('\n')
    .map((line) => {
      if (FENCE.test(line)) inCode = !inCode;
      return inCode ? line : wrapLine(line, columns);
    })
    .join('\n');
}

/** The parts of an explanation in which every line stands for itself. */
const PARTS_OF_LINES: ReadonlySet<string> = new Set(['The path of the data (evidence chain, source first)', 'Engine details']);

/**
 * An explanation with every paragraph and list item of its fix note on one line. A note is broken at
 * about 100 columns already; broken once more for a narrower window, it would have a short row after
 * every long one. Code, tables, the lines about the finding and the path of the data stay as they are.
 */
export function joinNoteLines(explanation: string): string {
  const lines: string[] = [];
  let joins = false;
  let inCode = false;
  /** The indentation of a line that goes on with the last one; -1 when nothing can. */
  let goesOn = -1;
  for (const line of explanation.split('\n')) {
    const indent = /^ */.exec(line)?.[0].length ?? 0;
    const blank = line.trim() === '';
    const fence = FENCE.test(line);
    const row = /^ *\|/.test(line);
    const item = /^ *(?:[-*+]|\d+\.) +/.exec(line)?.[0].length;
    // The title of a part: only the first line of all is not indented either.
    if (indent === 0 && !blank && lines.length > 0) joins = !PARTS_OF_LINES.has(line);
    else if (joins && !inCode && !blank && !fence && !row && item === undefined && indent === goesOn) {
      lines[lines.length - 1] += ` ${line.trimStart()}`;
      continue;
    }
    lines.push(line);
    if (fence) inCode = !inCode;
    goesOn = indent === 0 || blank || fence || row || inCode ? -1 : (item ?? indent);
  }
  return lines.join('\n');
}
