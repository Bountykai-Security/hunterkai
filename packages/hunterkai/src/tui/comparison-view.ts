/**
 * What became of the findings of a hand-over or of an earlier scan, as lines of a page: no longer
 * found, still found, new, and the ones HunterKai cannot tell about, each with its place and the reason.
 *
 * "No longer found" is all it says. It is never called fixed: HunterKai did not run the code, and it
 * does not see every check.
 *
 * @module
 */

import { nothingLeft, type CheckedHandover, type Comparison } from '../handover/index.js';
import type { ComparedRow } from '../handover/comparison.js';
import { HANDOVER_TIERS } from '../handover/selection.js';
import { SEVERITIES } from '../types.js';
import type { DetailLine } from './detail-rows.js';
import type { NotedFinding } from './finding-list.js';
import { placeOf } from './finding-view.js';
import { certaintyOf, countOf } from './finding-words.js';
import { displayLine } from './sanitize.js';

/** Findings named in one list, at most. */
const MAX_LISTED = 200;
/** Files named, at most. */
const MAX_FILES = 10;

/** What changed, in one or two sentences. */
export function comparisonSummary(comparison: Comparison, listed: number): string {
  const { fresh } = comparison;
  const [gone, still, unclear] = [comparison.noLongerFound.length, comparison.stillFound.length, comparison.cannotTell.length];
  const one = listed === 1;
  const are = (count: number): string => `${count} ${count === 1 ? 'is' : 'are'}`;
  let text: string;
  if (listed === 0) text = '';
  else if (gone === listed) text = one ? 'The finding is no longer found.' : `None of the ${listed} findings is found any more.`;
  else if (still === listed) text = one ? 'The finding is still found.' : `All ${listed} findings are still found.`;
  else if (unclear === listed) text = `HunterKai cannot tell whether ${one ? 'the finding is' : `the ${listed} findings are`} still there.`;
  else {
    const parts = [
      ...(gone > 0 ? [`${are(gone)} no longer found`] : []),
      ...(still > 0 ? [`${are(still)} still found`] : []),
      ...(unclear > 0 ? [`HunterKai cannot tell about ${unclear}`] : []),
    ];
    text = `Of ${listed} findings, ${parts.slice(0, -1).join(', ')} and ${parts.at(-1)}.`;
  }
  const lessSure = comparison.stillFound.filter((row) => row.lessSure === true).length;
  if (lessSure > 0) text += ` HunterKai is less sure of ${lessSure} that ${lessSure === 1 ? 'is still found, so leaving it' : 'are still found, so leaving them'} is no failure.`;
  return `${text}${fresh.length > 0 ? ` ${countOf(fresh.length, 'finding is new', 'findings are new')}.` : ''}`.trim();
}

/** The same after the name of the scan it was compared with: `Compared with the scan before: all 3 findings are still found.` */
export function comparedWith(what: string, summary: string): string {
  return `Compared with ${what}: ${summary.startsWith('HunterKai') ? summary : `${summary.charAt(0).toLowerCase()}${summary.slice(1)}`}`;
}

/** How sure HunterKai is of a finding that the list of the findings does not put first; `undefined` for the others. */
function unsureWord({ finding, tierNow: tier = finding.tier }: ComparedRow): string | undefined {
  return HANDOVER_TIERS.includes(tier) ? undefined : certaintyOf({ tier }).word;
}

/** The place of a finding in a list that begins with the worst; the ones HunterKai is less sure of come last. */
function rank(row: ComparedRow): number {
  return SEVERITIES.indexOf(row.finding.severity) + (unsureWord(row) === undefined ? 0 : SEVERITIES.length);
}

/** What a list says about a finding: an id only where it counts in the scan now, and how sure HunterKai is only where that needs saying. */
function listed(row: ComparedRow, id: string | undefined): NotedFinding {
  const { finding, note } = row;
  return {
    id: id === undefined ? '' : displayLine(id, 40),
    severity: finding.severity,
    title: displayLine(finding.title, 300),
    place: placeOf(finding.location),
    word: unsureWord(row) ?? '',
    note: note === undefined ? undefined : displayLine(note, 1000),
  };
}

function section(title: string, about: string, list: readonly ComparedRow[], idOf: (row: ComparedRow) => string | undefined = (row) => row.idNow): DetailLine[] {
  if (list.length === 0) return [];
  const worstFirst = [...list].sort((a, b) => rank(a) - rank(b)).slice(0, MAX_LISTED);
  return [
    { tone: 'heading', text: `${title} (${list.length})${about === '' ? '' : `: ${about}`}` },
    { tone: 'findings', findings: worstFirst.map((row) => listed(row, idOf(row))) },
    ...(list.length > MAX_LISTED ? [{ tone: 'text', text: `  and ${list.length - MAX_LISTED} more` } as const] : []),
  ];
}

/** The lines below the summary. `handedOver`: the findings were in a file for a coding agent. */
export function comparisonPage({ comparison, otherVersion }: Pick<CheckedHandover, 'comparison' | 'otherVersion'>, version: string, handedOver = true): DetailLine[] {
  const { unfinished } = comparison;
  const lines: DetailLine[] = [];
  const say = (text: string): void => {
    lines.push(...(lines.length === 0 ? [] : [{ tone: 'text', text: '' } as const]), { tone: 'text', text });
  };
  if (unfinished.length > 0) {
    const files = unfinished.slice(0, MAX_FILES).map((file) => displayLine(file, 300)).join(', ');
    const more = unfinished.length > MAX_FILES ? ` and ${unfinished.length - MAX_FILES} more` : '';
    lines.push({ tone: 'label', text: `HunterKai could not read all of ${files}${more} this time, so findings can be missing there. Look for code that HunterKai's parser could not read.` });
  }
  lines.push(
    ...section('Still found', '', comparison.stillFound),
    ...section('Cannot tell', 'look at these yourself', comparison.cannotTell),
    ...section('New', `the earlier scan did not report ${comparison.fresh.length === 1 ? 'it' : 'them'}`, comparison.fresh, (row) => row.finding.id),
    ...section('No longer found', '', comparison.noLongerFound),
  );
  if (comparison.noLongerFound.length > 0) {
    say('"No longer found" means that HunterKai does not report it any more. It does not prove that the weakness is gone: read the change.');
  }
  if (!nothingLeft(comparison) && comparison.stillFound.length > 0) {
    say(`If you read the code and a finding is harmless, dismiss it with a reason.${handedOver ? ' Until then it is handed over again.' : ''}`);
  }
  for (const remark of comparison.remarks) say(displayLine(remark, 1000));
  if (otherVersion !== undefined) {
    const what = handedOver ? 'scan of the file' : 'earlier scan';
    say(`HunterKai ${displayLine(otherVersion, 40)} made the ${what} and this is ${displayLine(version, 40)}. Their rules can differ, so a finding can come or go for that reason alone.`);
  }
  return lines;
}
