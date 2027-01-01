/**
 * How a finding looks in a list: a badge that says how bad it is, what it is, where it is, how sure
 * HunterKai is of it, and its id for the commands. One row where every finding of the list fits on one,
 * so that the parts stand below each other, and two or more otherwise. No title and no path is cut.
 *
 * @module
 */

import { SEVERITIES, type Finding, type Severity } from '../types.js';
import { certaintyOf } from './finding-words.js';
import { findingSummary, type FindingSummary } from './finding-view.js';
import { readingRows, textWidth } from './text-rows.js';

/** Columns of the longest severity. */
export const SEVERITY_COLUMNS = Math.max(...SEVERITIES.map((severity) => severity.length));
/** Columns of a badge. */
export const BADGE_COLUMNS = SEVERITY_COLUMNS + 2;

/** What stands on a badge: the severity in the middle of [`BADGE_COLUMNS`] columns. */
export function badgeWords(severity: Severity): string {
  const word = severity.toUpperCase();
  return `${' '.repeat(Math.floor((BADGE_COLUMNS - word.length) / 2))}${word}`.padEnd(BADGE_COLUMNS);
}

/** What a list says about a finding, escaped. */
export interface ListedFinding extends FindingSummary {
  /** The word for how sure HunterKai is of it; empty where the list does not say it. */
  readonly word: string;
}

/** A finding, and what there is to say about it below its rows. */
export interface NotedFinding extends ListedFinding {
  readonly note?: string | undefined;
}

/** What a list says about `finding`. */
export function listedFinding(finding: Finding): ListedFinding {
  return { ...findingSummary(finding), word: certaintyOf(finding).word };
}

/** What a piece of a row says. The badge brings its own colours. */
export type ListRole = 'badge' | 'title' | 'place' | 'aside';

/** A piece of a row, with the spaces before and after it. */
export interface ListCell {
  readonly role: ListRole;
  readonly text: string;
}

/** One terminal row of a finding. */
export type ListRow = readonly ListCell[];

/** How the findings of a list are laid out. */
export interface ListLayout {
  /** Columns for each row. */
  readonly width: number;
  /** The widths of the parts when each finding takes one row. */
  readonly columns?: { readonly title: number; readonly place: number; readonly word: number };
}

/** Columns between the parts of a row. */
const GAP = '  ';
/** Columns before the title: the badge and the space after it. */
const TITLE_AT = BADGE_COLUMNS + GAP.length;
/** Fewest columns for a title beside the badge. */
const MIN_TITLE_COLUMNS = 20;

function pad(text: string, width: number): string {
  return text + ' '.repeat(Math.max(0, width - textWidth(text)));
}

/** The layout for a list of `findings` on rows of `width` columns. */
export function listLayout(findings: readonly ListedFinding[], width: number): ListLayout {
  let title = 0;
  let place = 0;
  let word = 0;
  let id = 0;
  for (const finding of findings) {
    title = Math.max(title, textWidth(finding.title));
    place = Math.max(place, textWidth(finding.place));
    word = Math.max(word, textWidth(finding.word));
    id = Math.max(id, textWidth(finding.id));
    if (TITLE_AT + title + place + word + id + 3 * GAP.length > width) return { width };
  }
  return { width, columns: { title, place, word } };
}

/** Columns before the rows below the badge: they stand below the title, or further left where that has no room. */
function belowAt(width: number): number {
  return width - TITLE_AT >= MIN_TITLE_COLUMNS ? TITLE_AT : GAP.length;
}

/** The rows of one finding. */
export function listRows({ id, severity, title, place, word }: ListedFinding, layout: ListLayout): ListRow[] {
  const badge: ListCell = { role: 'badge', text: badgeWords(severity) };
  if (layout.columns !== undefined) {
    return [
      [
        badge,
        { role: 'title', text: GAP + pad(title, layout.columns.title) },
        { role: 'place', text: GAP + pad(place, layout.columns.place) },
        { role: 'aside', text: `${layout.columns.word > 0 ? GAP + pad(word, layout.columns.word) : ''}${GAP}${id}` },
      ],
    ];
  }
  const beside = belowAt(layout.width) === TITLE_AT;
  const indent = ' '.repeat(belowAt(layout.width));
  const room = layout.width - indent.length;
  const titles = readingRows(title, room);
  const rows: ListRow[] = [[badge, ...(beside ? [{ role: 'title', text: GAP + (titles[0] ?? '') } as const] : [])]];
  for (const text of beside ? titles.slice(1) : titles) rows.push([{ role: 'title', text: indent + text }]);
  const aside = [word, id].filter((part) => part !== '').join(' · ');
  const after = aside === '' ? '' : ` · ${aside}`;
  if (textWidth(place + after) <= room) {
    rows.push([{ role: 'place', text: indent + place }, { role: 'aside', text: after }]);
  } else {
    for (const text of readingRows(place, room)) rows.push([{ role: 'place', text: indent + text }]);
    for (const text of aside === '' ? [] : readingRows(aside, room)) rows.push([{ role: 'aside', text: indent + text }]);
  }
  return rows;
}

/** The rows of what there is to say about a finding, below its title. */
export function noteRows({ note = '' }: NotedFinding, width: number): string[] {
  const indent = belowAt(width);
  return note === '' ? [] : readingRows(note, width - indent).map((text) => ' '.repeat(indent) + text);
}

/** What `/find` and the filter of the list look into, in lower case. */
export function searchText(finding: Finding): string {
  const { id, severity, title, place, word } = listedFinding(finding);
  return [severity, title, place, word, id, finding.class, finding.rule_id].join(' ').toLowerCase();
}

/** The findings that hold every word of `words`, in any order; all of them without a word. */
export function matching(findings: readonly Finding[], words: string): readonly Finding[] {
  const wanted = words.toLowerCase().split(/\s+/).filter((word) => word !== '');
  if (wanted.length === 0) return findings;
  return findings.filter((finding) => {
    const text = searchText(finding);
    return wanted.every((word) => text.includes(word));
  });
}
