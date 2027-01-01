/**
 * The page of one finding, for somebody who sees such a finding for the first time: what is wrong,
 * how HunterKai got there (step by step, each with its place and its line of code), what may make it
 * harmless, and how to fix it.
 *
 * The advice is the fix note that ships with HunterKai. The evidence is the engine's record. The page
 * says what HunterKai did not work out, and it never calls a finding proven. The record as the engine
 * wrote it, with its own terms, is `findingDetail`.
 *
 * Every string of the project (path, symbol, code) is escaped here, and the code of a secret is never
 * shown.
 *
 * @module
 */

import { MAX_CONDITION_CHARS, addressChecks, adviceFor, stepWords, undecidedCondition, whyNotSafe } from '../handover/document.js';
import { fixAdvice, type FixAdvice } from '../handover/fix-advice.js';
import type { Finding, Location } from '../types.js';
import type { DetailLine, TextLine, TextTone } from './detail-rows.js';
import { certaintyOf, countOf, reasonInWords } from './finding-words.js';
import { isSecretFinding, maskedSecret, placeOf } from './finding-view.js';
import { displayBlock, displayLine } from './sanitize.js';

/** Lines of code shown for one place. */
const MAX_CODE_LINES = 3;
/** The engine records only the ends of a longer path (`hunterkai_engine::records::MAX_WITNESS_STEPS`). */
const MAX_RECORDED_STEPS = 48;
/** Checks named on a page, at most. */
const MAX_NAMED_CHECKS = 10;

/** Why a finding is not open any more. */
const CLOSED: Readonly<Partial<Record<Finding['disposition'], string>>> = {
  human_dismissed: 'closed: a person dismissed it',
  baselined: 'closed: the baseline of this project accepts it',
  refuted_with_engine_certificate: 'closed: HunterKai ruled it out',
};

/** `app/db.py:31 in find`. */
function placeAndSymbol(location: Location): string {
  const symbol = location.symbol === undefined || location.symbol === '' ? '' : ` in ${displayLine(location.symbol, 200)}`;
  return `${placeOf(location)}${symbol}`;
}

/** What decides where a joined statement is taken apart: an escaped character, a quote, or the space of a line break and the indentation after it. */
const JOINTS = /\\.|'''|"""|['"`]| {3,}/g;

/**
 * The lines of a statement of `count` lines, which the engine joined with spaces. Spaces in quotes that
 * cannot go on in the next line belong to the text. When there are more places to take the statement
 * apart than it has lines, some of them are no line breaks, and it stays as it is.
 */
function linesOf(snippet: string, count: number): string[] {
  const lines: string[] = [];
  let quote = '';
  let from = 0;
  for (const { 0: joint, index } of snippet.matchAll(JOINTS)) {
    if (joint.startsWith(' ')) {
      if (quote === "'" || quote === '"') continue;
      lines.push(snippet.slice(from, index));
      from = index + joint.length;
    } else if (quote === joint) quote = '';
    else if (quote === '' && !joint.startsWith('\\')) quote = joint;
  }
  lines.push(snippet.slice(from));
  return lines.length > count ? [snippet] : lines;
}

/** The code of a place, each line of the source for itself. */
function codeLines(finding: Finding, location: Location): string[] {
  const { snippet, span } = location;
  if (isSecretFinding(finding) || snippet === undefined || snippet.trim() === '') return [];
  const count = Math.max(1, span.end_line - span.start_line + 1);
  const parts = linesOf(snippet.trim(), count);
  const shown = parts.slice(0, MAX_CODE_LINES);
  const rows = shown.map((part) => displayBlock(part, 2000, 12).replaceAll('\n', ' '));
  if (parts.length > shown.length) rows.push(`… ${countOf(count - shown.length, 'more line')}`);
  return rows;
}

/** Bold marks are for a Markdown reader. */
function withoutMarks(text: string): string {
  return text.replace(/\*\*(.+?)\*\*/g, '$1').replace(/^#+ +/, '');
}

/**
 * The text of a fix note as lines of a page: a paragraph and an item of a list are one line each, which
 * breaks at the width of the window, and code keeps its lines. `code` says whether it is code to take over.
 */
export function noteLines(text: string, code: 'code' | 'remedy' = 'code'): TextLine[] {
  const lines: TextLine[] = [];
  let open: { lead: string; text: string } | undefined;
  let inCode = false;
  const close = (): void => {
    if (open !== undefined) lines.push({ tone: 'text', text: `  ${open.lead}${withoutMarks(open.text)}` });
    open = undefined;
  };
  const blank = (): void => {
    if (lines.length > 0 && lines.at(-1)?.text !== '') lines.push({ tone: 'text', text: '' });
  };
  for (const row of displayBlock(text).split('\n')) {
    if (/^\s*(?:`{3,}|~{3,})/.test(row)) {
      close();
      if (!inCode) blank();
      inCode = !inCode;
      if (!inCode) blank();
      continue;
    }
    if (inCode) {
      lines.push({ tone: code, text: `    │ ${row}` });
      continue;
    }
    const line = row.trim();
    const item = /^(?:[-*]|(\d{1,2}\.)) +(.*)$/.exec(line);
    if (line === '') {
      close();
      blank();
    } else if (item !== null) {
      close();
      open = { lead: `${item[1] ?? '•'} `, text: item[2] ?? '' };
    } else if (open === undefined) open = { lead: '', text: line };
    else open.text += ` ${line}`;
  }
  close();
  while (lines.at(-1)?.text === '') lines.pop();
  return lines;
}

/** The advice for a finding: the installed fix note without the examples of another language. */
export function adviceOf(finding: Finding, note: string | undefined): FixAdvice | undefined {
  return note === undefined ? undefined : adviceFor(fixAdvice(note), finding.location.path);
}

/** The headings of a note that say when a finding is harmless; the others belong to the fix. */
function isAboutHarmless(heading: string): boolean {
  return /does not apply|not a problem|false alarm/i.test(heading);
}

/** Checks as a list, the first of them. */
function named(checks: readonly string[]): string {
  const rest = checks.length - MAX_NAMED_CHECKS;
  return checks.slice(0, MAX_NAMED_CHECKS).map((check) => displayLine(check, 200)).join('; ') + (rest > 0 ? `; and ${rest} more` : '');
}

/** The lines of the page. `note` is the text of the finding's fix note, when it is installed. */
export function findingPage(finding: Finding, note: string | undefined): DetailLine[] {
  const lines: DetailLine[] = [];
  const push = (tone: TextTone, text: string): void => {
    lines.push({ tone, text });
  };
  const section = (title: string): void => {
    push('text', '');
    push('heading', title);
  };
  const advice = adviceOf(finding, note);
  const isFlow = finding.claim_type === 'flow';
  const certainty = certaintyOf(finding);

  push('title', displayLine(finding.title, 300));
  push('place', placeAndSymbol(finding.location));
  push('text', `${certainty.word}: ${certainty.meaning}`);
  const closed = CLOSED[finding.disposition];
  if (closed !== undefined) push('warning', closed);

  section('What is wrong');
  // The message about a path names the engine's rule for the call; the note says it for people.
  if (!isFlow || advice?.wrong === undefined) push('text', `  ${displayLine(finding.message, 2000)}`);
  if (advice?.wrong !== undefined) {
    if (!isFlow) push('text', '');
    lines.push(...noteLines(advice.wrong));
  }
  if (isSecretFinding(finding)) {
    const masked = maskedSecret(finding);
    push('text', masked === undefined ? '  The line holds a secret, so it is not shown here.' : `  The secret is not shown here. It begins like this: ${masked}`);
  }

  const steps = finding.witness ?? [];
  if (steps.length > 0) {
    section('Evidence: the path of the data, step by step');
    lines.push({
      tone: 'trail',
      steps: steps.map((step) => ({ code: codeLines(finding, step.location), place: placeOf(step.location), words: displayLine(stepWords(step), 400), danger: step.kind === 'sink' })),
    });
    if (steps.length >= MAX_RECORDED_STEPS) {
      push('text', `  Of a longer path only the first ${MAX_RECORDED_STEPS / 2} and the last ${MAX_RECORDED_STEPS / 2} steps are listed.`);
    }
    if (finding.alt_witnesses > 0) push('text', `  Data from ${countOf(finding.alt_witnesses, 'other place')} reaches the same call.`);
  } else {
    section(isFlow ? 'Evidence: where the data goes' : 'Evidence: the line');
    if (finding.source !== undefined) push('text', `  The data enters at ${placeAndSymbol(finding.source)}.`);
    lines.push({ tone: 'trail', steps: [{ code: codeLines(finding, finding.location), place: placeAndSymbol(finding.location), words: '', danger: true }] });
  }

  section('What may make it harmless');
  const condition = undecidedCondition(finding);
  if (condition !== undefined) {
    // That there is a condition says less than the condition itself.
    const reason = finding.tier === 'plausible' && finding.blocking_cause !== 'undecided-condition' ? `${reasonInWords(finding)}, and ` : '';
    push('text', `  HunterKai is less sure of this one: ${reason}${displayLine(condition, MAX_CONDITION_CHARS)}.`);
  } else if (finding.tier === 'plausible') push('text', `  HunterKai is less sure of this one: ${reasonInWords(finding)}.`);
  const address = addressChecks(finding);
  if (address !== undefined) push('text', `  Before the request, ${displayLine(address, MAX_CONDITION_CHARS)}.`);
  if (isFlow) {
    const guards = finding.guards_on_chop ?? [];
    const sanitizers = finding.sanitizers_on_chop ?? [];
    if (guards.length > 0) {
      push(
        'text',
        `  There ${guards.length === 1 ? 'is a check' : 'are checks'} near the path: ${named(guards)}. HunterKai cannot work out whether ${guards.length === 1 ? 'it is' : 'they are'} good enough, so read ${guards.length === 1 ? 'it' : 'them'} first.`,
      );
    } else if (condition === undefined && address === undefined) {
      push('text', '  HunterKai saw no check on the path. It does not see every check: one can stand in another function.');
    }
    if (sanitizers.length > 0) {
      // The last part of a rule's name says what it is about; the engine details have all of it.
      const about = named(sanitizers.map((id) => id.split('.').at(-1) ?? id));
      push('text', `  HunterKai saw ${sanitizers.length === 1 ? 'something' : 'things'} near the path that can make data safe (${about}), but ${whyNotSafe(sanitizers.length)}`);
    }
    if (!finding.region_complete) push('text', '  A part of the path could not be read in full.');
  } else {
    push('text', '  HunterKai looked at this line. It does not know where and how the code runs.');
  }
  for (const part of advice?.more.filter(({ heading }) => isAboutHarmless(heading)) ?? []) {
    push('text', '');
    lines.push(...noteLines(part.text));
  }

  section('How to fix it');
  push('text', `  ${advice === undefined ? 'Remove the cause at the place named above' : displayLine(advice.title, 300)}.`);
  if (advice?.fix !== undefined) {
    push('text', '');
    lines.push(...noteLines(advice.fix, 'remedy'));
  }
  for (const part of advice?.more.filter(({ heading }) => !isAboutHarmless(heading)) ?? []) {
    push('text', '');
    push('label', `  ${displayLine(part.heading, 200)}`);
    lines.push(...noteLines(part.text, 'remedy'));
  }
  return lines;
}
