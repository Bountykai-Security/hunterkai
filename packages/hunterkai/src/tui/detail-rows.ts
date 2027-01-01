/**
 * The rows of a page to read: headings, text, code, findings, and the path of the data from where it
 * enters to the dangerous call. A page is written as lines, and [`detailRows`] lays them out for a width.
 * Nothing is cut: what is too long for a row goes on below.
 *
 * @module
 */

import type { Severity } from '../types.js';
import { listLayout, listRows, noteRows, type ListCell, type ListLayout, type NotedFinding } from './finding-list.js';
import { CLAW, CLAW_COLUMNS } from './logo.js';
import { CONTINUATION_MARK, exactRows, readingRows, textWidth } from './text-rows.js';

/** What a line of text is. */
export type TextTone = 'title' | 'heading' | 'label' | 'text' | 'place' | 'code' | 'remedy' | 'muted' | 'warning';

/** A line of text, escaped. `code` and `remedy`, which is code to take over, begin with a mark. */
export interface TextLine {
  readonly tone: TextTone;
  readonly text: string;
}

/** A place on the path of the data. Every string is escaped. */
export interface TrailStep {
  /** The lines of code; none where the code is not shown. */
  readonly code: readonly string[];
  readonly place: string;
  /** What happens there; empty when the heading says it. */
  readonly words: string;
  /** The dangerous call, or the risky line. */
  readonly danger: boolean;
}

/** The path of the data, or a single place. */
export interface TrailLine {
  readonly tone: 'trail';
  readonly steps: readonly TrailStep[];
}

/** Findings, each as a list shows it. */
export interface FindingsLine {
  readonly tone: 'findings';
  readonly findings: readonly NotedFinding[];
}

/** One line of a page. */
export type DetailLine = TextLine | TrailLine | FindingsLine;

/** How a piece of a row looks. */
export type PieceLook = 'claw' | 'plain' | 'strong' | 'small' | 'place' | 'line' | 'danger' | 'remedy' | 'warning';

/** A piece of a row. The badge of a finding has the look of its severity. */
export type Piece = { readonly look: PieceLook; readonly text: string } | { readonly look: 'badge'; readonly severity: Severity; readonly text: string };

/** One terminal row; an empty one has no pieces. */
export type DetailRow = readonly Piece[];

/** What a row says, without its looks. */
export function rowText(row: DetailRow): string {
  return row.map(({ text }) => text).join('');
}

const LOOKS: Readonly<Record<Exclude<TextTone, 'heading' | 'code' | 'remedy'>, PieceLook>> = {
  title: 'strong',
  label: 'strong',
  text: 'plain',
  place: 'place',
  muted: 'small',
  warning: 'warning',
};

/** The mark before a row of code. */
const CODE_MARK = '│ ';

function textRows({ tone, text }: TextLine, width: number): DetailRow[] {
  if (text === '') return [[]];
  const indent = /^ */.exec(text)?.[0] ?? '';
  switch (tone) {
    case 'heading':
      return readingRows(text, width - CLAW_COLUMNS).map((row, i) => [
        { look: 'claw', text: (i === 0 ? CLAW : '').padEnd(CLAW_COLUMNS) },
        { look: 'strong', text: row },
      ]);
    case 'code':
    case 'remedy': {
      const mark = indent + CODE_MARK;
      return exactRows(text, width, mark + CONTINUATION_MARK).map((row) => [
        { look: 'small', text: row.slice(0, mark.length) },
        { look: tone === 'remedy' ? 'remedy' : 'plain', text: row.slice(mark.length) },
      ]);
    }
    default: {
      // A paragraph goes on below its first word, and an item of a list below the text after its mark.
      const below = tone === 'text' ? ' '.repeat(/^ *(?:• |\d+\. )?/.exec(text)?.[0].length ?? 0) : `${indent}  `;
      return readingRows(text, width, below).map((row) => [{ look: LOOKS[tone], text: row }]);
    }
  }
}

/** Columns before the marks of a path. */
const TRAIL_INDENT = '  ';
const STEP = '● ';
const DANGER = '■ ';
const DOWN = '│ ';
/** Columns of a mark and the space after it. */
const MARK_COLUMNS = 2;
/** Between the parts of a step that stand beside each other. */
const GAP = '  ';

function padded(text: string, width: number): string {
  return text + ' '.repeat(Math.max(0, width - textWidth(text)));
}

/**
 * The path of the data as a line from the first place to the last. Each place stands beside its code
 * where every one of them fits there, and below it otherwise. The line has a row for itself between two
 * places, unless it goes on beside what stands below the code and the page is not `airy`.
 */
function trailRows(steps: readonly TrailStep[], width: number, airy: boolean): DetailRow[] {
  const room = width - TRAIL_INDENT.length - MARK_COLUMNS;
  const widest = (of: (step: TrailStep) => string): number => Math.max(0, ...steps.map((step) => textWidth(of(step))));
  const columns = { code: widest(({ code }) => code[0] ?? ''), place: widest(({ place }) => place) };
  const beside = steps.every(({ code }) => code.length === 1) && columns.code + columns.place + widest(({ words }) => words) + 2 * GAP.length <= room;
  const down: Piece = { look: 'line', text: TRAIL_INDENT + DOWN };
  const nothing: Piece = { look: 'plain', text: ' '.repeat(TRAIL_INDENT.length + MARK_COLUMNS) };
  return steps.flatMap(({ code, place, words, danger }, i) => {
    const mark: Piece = { look: danger ? 'danger' : 'line', text: TRAIL_INDENT + (danger ? DANGER : STEP) };
    const isLast = i === steps.length - 1;
    const look = danger ? 'strong' : 'plain';
    const said: Piece[][] = beside
      ? [[{ look, text: padded(code[0] ?? '', columns.code) }, { look: 'place', text: GAP + padded(place, columns.place) }, { look: 'small', text: GAP + words }]]
      : [
          ...code.flatMap((line) => exactRows(line, room)).map((text): Piece[] => [{ look, text }]),
          ...(textWidth(place + GAP + words) <= room
            ? [[{ look: 'place', text: place }, { look: 'small', text: words === '' ? '' : GAP + words }] satisfies Piece[]]
            : [...readingRows(place, room).map((text): Piece[] => [{ look: 'place', text }]), ...(words === '' ? [] : readingRows(words, room)).map((text): Piece[] => [{ look: 'small', text }])]),
        ];
    const below = isLast ? nothing : down;
    return [...said.map((pieces, r) => [r === 0 ? mark : below, ...pieces]), ...(isLast || !(airy || beside) ? [] : [[{ look: 'line', text: TRAIL_INDENT + DOWN.trimEnd() } as const]])];
  });
}

/** Columns before the badges on a page: those of the mark that a list has for the chosen finding. */
const FINDING_INDENT = '  ';

function pieceOf({ role, text }: ListCell, severity: Severity): Piece {
  return role === 'badge' ? { look: 'badge', severity, text } : { look: role === 'title' ? 'plain' : 'small', text };
}

function findingRows(findings: readonly NotedFinding[], layout: ListLayout): DetailRow[] {
  const before: Piece = { look: 'plain', text: FINDING_INDENT };
  return findings.flatMap((finding) => [
    ...listRows(finding, layout).map((row) => [before, ...row.map((cell) => pieceOf(cell, finding.severity))]),
    ...noteRows(finding, layout.width).map((text) => [before, { look: 'plain' as const, text }]),
  ]);
}

/**
 * The rows of a page at `width`: text breaks between words and keeps its indentation. A snippet keeps
 * its white space, and a mark starts each row that continues it. A heading has an empty row before it,
 * and one after it where the page is `airy`.
 */
export function detailRows(lines: readonly DetailLine[], width: number, airy = false): DetailRow[] {
  const rows: DetailRow[] = [];
  // The parts of all findings of a page stand below each other.
  const layout = listLayout(lines.flatMap((line) => (line.tone === 'findings' ? line.findings : [])), width - FINDING_INDENT.length);
  for (const line of lines) {
    if (line.tone === 'heading' && rows.length > 0 && rows.at(-1)?.length !== 0) rows.push([]);
    if (line.tone === 'trail') rows.push(...trailRows(line.steps, width, airy));
    else if (line.tone === 'findings') rows.push(...findingRows(line.findings, layout));
    else rows.push(...textRows(line, width));
    if (line.tone === 'heading' && airy) rows.push([]);
  }
  return rows;
}
