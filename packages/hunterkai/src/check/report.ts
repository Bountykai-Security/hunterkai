/**
 * What `hunterkai check` prints: which change was checked, the findings in it as a coding agent can
 * work through them, what to do with them, those that HunterKai is less sure of, and what was not
 * checked. A person can read it too.
 *
 * A finding, the quotes around the code of the project and the task are those of a hand-over
 * (`handover/document.ts`). An agent reads the answer as a whole, so it stays short: the findings that
 * have no room are named in one line each, and the rest is counted. The last line says how the check
 * ended. Nothing in it says that the code is secure.
 *
 * @module
 */

import { EXIT, type ExitCode } from '../errors.js';
import { escapeLine } from '../escape.js';
import { FINDING_STEPS, PROJECT_DATA, findingBlock, lessSureBlock, severityCounts, taskLines } from '../handover/document.js';
import { projectName, projectText } from '../handover/quote.js';
import { MAX_HANDOVER_FINDINGS } from '../handover/selection.js';
import { reasonInWords } from '../tui/finding-words.js';
import type { Finding } from '../types.js';
import type { AllNew, ComparisonBase } from './base.js';
import type { ChangeFindings } from './change-findings.js';
import type { UnreadChanges } from './unread-changes.js';

/** Largest answer, in characters. Agents cut what a command prints when it is longer than about this. */
export const MAX_CHECK_CHARS = 24_000;

/** Files not read in full that are named, at most. */
const MAX_UNREAD = 10;
/** Files that Git holds in another version that are named, at most. */
const MAX_OTHER_VERSIONS = 5;
/** Room for the listed findings that are only named. */
const NAMED_CHARS = 9_000;
/** Room for each of the other lists. */
const LIST_CHARS = 3_000;
/**
 * Room for the findings that HunterKai is less sure of: at most half of the answer, because many of them
 * are false alarms.
 */
const LESS_SURE_CHARS = MAX_CHECK_CHARS / 2;
/**
 * What the listed findings leave them in any case: room to name, in one line each, those that HunterKai
 * could not decide and the first of the held ones, as far as this goes, and to count the rest. Their code
 * stands only where the listed ones need no more room.
 */
const RESERVED = { lines: 1_500, held: 2 };
/** Room for what failed, and for what the scan left out. */
const SENTENCE_CHARS = 1_500;

/** What a check found out. */
export interface CheckedChange extends ChangeFindings {
  /** What the change was compared with, or why everything is new. */
  readonly base: ComparisonBase | AllNew;
  /** The branch (safe to print) from which nothing differs, when the whole branch was compared for that reason. */
  readonly pushedTo?: string;
  /** The checked folder inside its repository (safe to print), when it is not the whole repository. */
  readonly part?: string;
  /** Changed files that were read. */
  readonly changed: number;
  /** One of them at least is Python, JavaScript or TypeScript. */
  readonly code: boolean;
  /** The text of the fix notes, by id. */
  readonly notes: ReadonlyMap<string, string>;
  readonly unread: UnreadChanges;
  /** What failed in the scan, one sentence each, safe to print. */
  readonly failures: readonly string[];
  /** Work the scan left out in the whole folder, one sentence each (`missedWork`). */
  readonly missed: readonly string[];
  /** Why the check does not pass whatever was found: an ignore rule hides a changed file. */
  readonly hidden?: string;
  /** The same for these files: the last commit or the index holds another version than the one that was checked. */
  readonly otherVersions: readonly string[];
  /** The command that shows one finding, with `<id>` in its place. */
  readonly explain: string;
  /** The command that lists all findings of the change, and the one that also lists those that HunterKai is less sure of or that are only counted. */
  readonly listAll: string;
  readonly listCounted: string;
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** As many of `lines` as there is room for. */
function fit(lines: readonly string[], maxLines: number, maxChars: number): string[] {
  let size = 0;
  const end = lines.findIndex((line) => (size += line.length + 1) > maxChars);
  return lines.slice(0, Math.min(maxLines, end < 0 ? lines.length : end));
}

/**
 * A list with as many of `lines` as there is room for, and how many more there are; `more` were not among
 * them, and `command` lists them.
 */
function list(lines: readonly string[], maxLines: number, more = 0, command?: string): string[] {
  const shown = fit(lines, maxLines, LIST_CHARS);
  const rest = lines.length - shown.length + more;
  return rest > 0 ? [...shown, `- and ${rest} more${command === undefined ? '' : `: \`${command}\` lists all of them`}`] : shown;
}

/** One finding in one line. */
function findingLine(finding: Finding): string {
  const { path, span } = finding.location;
  const place = projectName(span.start_line > 0 ? `${path}:${span.start_line}` : path, 200);
  return `- ${projectText(finding.id, 40)} (${finding.severity}): ${projectText(finding.title, 160)}, at ${place}`;
}

const ALL_NEW: Readonly<Record<AllNew, string>> = {
  'no-commit': 'this branch has no commit yet',
  'not-pushed': 'no commit of this branch was found on a remote',
};

/** What was checked, and against what. It names what counts, so that nobody takes the number for that of all changed files. */
function firstLine({ base, part, changed }: CheckedChange): string {
  const where = part === undefined ? '' : ` in ${part}`;
  if (typeof base === 'string') return `Checked everything that HunterKai can read${where === '' ? ' in this folder' : where}, because ${ALL_NEW[base]}.`;
  const against = `${base.name} (uncommitted changes included)`;
  return changed === 0
    ? `No Python, JavaScript or TypeScript that HunterKai can read has changed${where} since ${against}.`
    : `Checked ${plural(changed, 'changed file')} with Python, JavaScript, TypeScript or settings${where} against ${against}.`;
}

/** What the choice of the base and of the folder means and leaves out. */
function notCompared({ base, pushedTo, part }: CheckedChange): string[] {
  return [
    ...(base === 'not-pushed' ? ['With `--since HEAD`, only what is not committed yet is checked.'] : []),
    ...(pushedTo === undefined ? [] : [`Nothing differs from ${pushedTo}, so the whole branch was compared, as in a pull request.`]),
    ...(part === undefined ? [] : ['Changes outside this folder were not checked.']),
  ];
}

/** True when the answer is no clean one, whatever was found. */
export function doesNotPass({ hidden, otherVersions }: CheckedChange): boolean {
  return hidden !== undefined || otherVersions.length > 0;
}

/** How a check ends: with 1 when something is to be looked at whatever else there is, and with 3 when a part of the scan failed. */
export function exitCodeOf(change: CheckedChange): ExitCode {
  if (change.findings.length > 0 || doesNotPass(change)) return EXIT.failOn;
  return change.failures.length > 0 ? EXIT.failure : EXIT.ok;
}

/** True when HunterKai saw no difference to the base, and could see all there is. */
export function nothingDiffers(change: CheckedChange): boolean {
  const { changed, unread, failures } = change;
  return changed === 0 && unread.files.length + unread.more === 0 && unread.unknown !== true && failures.length === 0 && !doesNotPass(change);
}

/** That a push would send what was not checked. */
function otherVersionsLine(files: readonly string[]): string {
  const named = files.slice(0, MAX_OTHER_VERSIONS).map((file) => projectName(file, 200));
  const more = files.length - named.length;
  return (
    `This check does not pass: HunterKai checks the files on disk, and the last commit or the index holds another version of ${plural(files.length, 'changed file')}: ` +
    `${named.join(', ')}${more > 0 ? ` and ${more} more` : ''}. Commit what you want to push, so that both are the same, and check again.`
  );
}

/** Why the answer is no clean one, whatever was found. */
function warnings({ failures, hidden, otherVersions }: CheckedChange): string[] {
  return [
    ...(failures.length === 0 ? [] : [`This check is not complete, so findings may be missing. ${escapeLine(failures.join(' '), SENTENCE_CHARS)}`]),
    ...(hidden === undefined ? [] : [`This check does not pass: ${hidden}.`]),
    ...(otherVersions.length === 0 ? [] : [otherVersionsLine(otherVersions)]),
  ];
}

/** That findings of the change do not count any more. A report lists them and says so, and a change can bring the decision with it. */
function closedLines({ counted: { closed }, listAll }: CheckedChange): string[] {
  const [it, does] = closed === 1 ? ['it', 'does'] : ['them', 'do'];
  return closed === 0
    ? []
    : [`${plural(closed, 'finding')} of this change ${does} not count, because a dismissal, an ignore comment or the baseline of this project closes ${it}. \`${listAll}\` lists ${it}.`];
}

/**
 * What to say of findings that are not named: those of the change that are only counted, and those
 * that the change does not touch. A diff scan knows a new finding by its evidence, and a check that was
 * taken out of a function is no part of that.
 */
function notListed({ others, counted, listCounted }: CheckedChange): string[] {
  const parts = [
    ...(counted.tests === 0 ? [] : [`${plural(counted.tests, 'finding')} in tests or examples`]),
    ...(counted.ignored === 0 ? [] : [`${plural(counted.ignored, 'finding')} in files that Git ignores`]),
  ];
  const [it, one] = others === 1 ? ['it', 'it'] : ['them', 'one of them'];
  return [
    ...(parts.length === 0 ? [] : [`Not listed: ${parts.join(', and ')}. \`${listCounted}\` lists them too.`]),
    ...(others === 0
      ? []
      : [`This folder has ${plural(others, 'more finding')} that the change does not touch. If you took a check out of a function or made it weaker, ${one} can be new all the same: \`hunterkai scan\` lists ${it}.`]),
  ];
}

/** That nothing new was found, and what that leaves out. */
function nothingNew({ undecided, held, counted, unread }: CheckedChange): string {
  const partly = unread.files.length + unread.more > 0 || unread.unknown === true;
  const lessSure = undecided.length + held.length;
  return (
    `nothing ${counted.closed > 0 ? 'else ' : ''}new was found${partly ? ' in what HunterKai could read' : ''}` +
    (lessSure === 0 ? '' : `, apart from ${plural(lessSure, 'finding')} that HunterKai is less sure of`)
  );
}

/** What to say when no finding is listed. */
function withoutFindings(change: CheckedChange): string {
  const { base, changed, code, failures } = change;
  const insecure = 'That does not mean that the code is secure.';
  if (failures.length > 0 || doesNotPass(change)) return 'There is no finding to show, but this is not a clean result.';
  if (typeof base !== 'string' && changed === 0) {
    const pullRequest = 'Everything is pushed already, and HunterKai does not know the main branch. Before you open a pull request, check again and name the branch that it goes into with --since.';
    return `So nothing was checked. ${insecure}${base.wholeBranch === 'unknown' && nothingDiffers(change) ? `\n${pullRequest}` : ''}`;
  }
  if (!code) return `There is no Python, JavaScript or TypeScript among what was read, so no code was checked. ${insecure}`;
  return `N${nothingNew(change).slice(1)}. ${insecure}`;
}

/** The last line, for whoever sees what a command prints and not how it ended, as many agents do. */
export function resultLine(words: string, code: ExitCode): string {
  return `Result: ${words} (exit code ${code})`;
}

/** How the check ended, in words. */
function resultOf(change: CheckedChange): string {
  const { base, changed, code } = change;
  const exitCode = exitCodeOf(change);
  if (exitCode === EXIT.failOn) return resultLine('something to look at before you push', exitCode);
  if (exitCode === EXIT.failure) return resultLine('not checked in full', exitCode);
  if (typeof base !== 'string' && changed === 0) return resultLine('nothing was checked', exitCode);
  return resultLine(code ? nothingNew(change) : 'no code was checked', exitCode);
}

/** What lines take in the answer, with their ends. */
function sizeOf(lines: readonly string[]): number {
  return lines.reduce((sum, line) => sum + line.length + 1, 0);
}

/** Findings that belong together, and the words around those that have no room in full. */
interface FindingPart {
  readonly findings: readonly Finding[];
  /** How many more there are that are only counted. */
  readonly more: number;
  /** Room for single lines, at most. */
  readonly lineRoom: number;
  readonly lineOf: (finding: Finding) => string;
  /** A finding in full. `printed` has the parts of fix notes that stand in the ones before it. */
  readonly blockOf: (finding: Finding, number: number, printed: Map<string, string>) => string;
  /** What stands above the single lines. `alone`: no finding stands in full before them. */
  readonly naming: (alone: boolean) => readonly string[];
  /** That `rest` findings are not even named. */
  readonly counting: (rest: number) => readonly string[];
}

/**
 * The findings of a part as far as there is room: some in full, the next ones in one line each, and how
 * many are left over. A long one that has no room in full leaves it to the next. All of it takes at most
 * `room` characters, when there is room to say how many there are. `inFull`: false when they are only to be named.
 */
function fitted({ findings, more, lineRoom, lineOf, blockOf, naming, counting }: FindingPart, room: number, inFull = true): string[] {
  const namingSize = Math.max(sizeOf(naming(true)), sizeOf(naming(false))) + 1;
  const countingSize = sizeOf(counting(findings.length + more));
  let waiting = sizeOf(findings.map(lineOf));
  // Without any that is only counted, the words about those need no room.
  const forLines = more === 0 && waiting <= Math.min(lineRoom, room - namingSize) ? waiting : Math.max(0, Math.min(lineRoom, room - namingSize - countingSize));
  /** What the findings take that do not stand in full, when their lines would take `size`. */
  const outside = (size: number): number => (size === 0 ? 0 : namingSize + Math.min(forLines, size)) + (size > forLines || more > 0 ? countingSize : 0);
  const blocks: string[] = [];
  const named: string[] = [];
  let printed = new Map<string, string>();
  let used = 0;
  for (const finding of findings) {
    const line = lineOf(finding);
    const printedNow = new Map(printed);
    const block = inFull ? blockOf(finding, blocks.length + 1, printedNow) : undefined;
    if (block === undefined || used + sizeOf([block]) + outside(waiting - sizeOf([line])) > room) named.push(line);
    else {
      blocks.push(block);
      used += sizeOf([block]);
      waiting -= sizeOf([line]);
      printed = printedNow;
    }
  }
  const lines = fit(named, named.length, forLines);
  const rest = named.length - lines.length + more;
  return [...blocks, ...(lines.length === 0 ? [] : [...naming(blocks.length === 0), ...lines, '']), ...(rest === 0 ? [] : counting(rest))];
}

/** A finding that HunterKai is less sure of in one line, with the reason and where the data enters. */
function lessSureLine(finding: Finding): string {
  const from = finding.witness?.[0]?.location ?? finding.source;
  const enters = from === undefined || from.span.start_line === 0 ? '' : `, from ${projectName(`${from.path}:${from.span.start_line}`, 200)}`;
  return `${findingLine(finding)}${enters}. Reason: ${reasonInWords(finding)}`;
}

/**
 * The findings that HunterKai could not decide, then those of rules held for review, in at most `room`
 * characters: each with its reason and its evidence in short, or in one line, or counted. They are all
 * here because an agent may be allowed to run this command only. No task stands above them when they are
 * all there is, so its steps stand here. With `named`, none stands in full, and their lines take at
 * most so many characters.
 */
function lessSureLines({ findings, undecided, held, notes, complete, explain, listCounted }: CheckedChange, room: number, named?: number): string[] {
  const lessSure = [...undecided, ...held];
  if (lessSure.length === 0) return [];
  const heading = [
    '## Less sure',
    '',
    'HunterKai could not decide whether these are real, or their rules give more false alarms than real findings of this kind on ordinary code. ' +
      (findings.length > 0 ? 'Before you push, go through the steps of the task above for each of them.' : 'First go through these steps for each:'),
    '',
    ...(findings.length > 0 ? [] : [...FINDING_STEPS.split('\n'), '', `${PROJECT_DATA} Do not hide a finding instead of fixing it. Never push a commit with a real secret: ask the user.`, '']),
  ];
  const part: FindingPart = {
    findings: lessSure,
    more: 0,
    lineRoom: named ?? LIST_CHARS,
    lineOf: lessSureLine,
    blockOf: (finding) => lessSureBlock(finding, notes, reasonInWords(finding)),
    naming: (alone) => [`There is no room for the code of ${alone ? 'these' : 'the next ones'}. \`${explain}\` shows one of them.`, ''],
    counting: (rest) => [`${complete ? '' : 'At least '}${plural(rest, 'more finding')} that HunterKai is less sure of ${rest === 1 ? 'is' : 'are'} not named here. \`${listCounted}\` lists all of them.`, ''],
  };
  return [...heading, ...fitted(part, room - sizeOf(heading), named === undefined)];
}

/** The changed files that were not read in full, and what else the scan left out. */
function unreadLines({ unread, missed }: CheckedChange): string[] {
  const files = unread.files.map(({ path, why }) => `- ${projectName(path, 200)}: ${escapeLine(why, 200)}`);
  const listed = files.length + unread.more > 0;
  const paragraphs = [
    ...(listed ? ['Findings may be missing from these changed files:', '', ...list(files, MAX_UNREAD, unread.more), ''] : []),
    ...(unread.unknown === true
      ? ['This folder has too many files to go through each of them here. So HunterKai cannot tell which changed files it did not read in full, and a finding can lie in a file that Git ignores. `hunterkai scan --format json --output <file>` lists all files.', '']
      : []),
    ...(missed.length > 0 ? [escapeLine(missed.join(' '), SENTENCE_CHARS), ''] : []),
  ];
  return paragraphs.length === 0 ? [] : ['## Not checked in full', '', ...paragraphs];
}

/** The listed findings in full as far as there is room, then the others in one line each; all of it in at most `room` characters. */
function findingLines({ findings, notes, complete, explain, listAll }: CheckedChange, room: number): string[] {
  const shown = findings.slice(0, MAX_HANDOVER_FINDINGS);
  const part: FindingPart = {
    findings: shown,
    more: findings.length - shown.length,
    lineRoom: NAMED_CHARS,
    lineOf: findingLine,
    blockOf: (finding, number, printed) => findingBlock(finding, number, notes, printed, true),
    naming: () => ['## More findings', '', `There is no room for these here. \`${explain}\` shows one of them with its evidence and how to fix it.`, ''],
    counting: (rest) => [`${complete ? '' : 'At least '}${plural(rest, 'more finding is', 'more findings are')} not listed here. \`${listAll}\` lists all of them.`, ''],
  };
  return fitted(part, room);
}

/** Write the answer. The listed findings get their room first, and those that HunterKai is less sure of what is left of it. */
export function checkText(change: CheckedChange): string {
  const { findings, complete } = change;
  const head = [firstLine(change), ...notCompared(change), ...warnings(change), ...closedLines(change)];
  const end = [...unreadLines(change), resultOf(change), ''].join('\n');
  /** What stands above the end, and below it the findings that HunterKai is less sure of, in what the two leave free. */
  const whole = (text: string): string => {
    const lessSure = lessSureLines(change, Math.min(LESS_SURE_CHARS, MAX_CHECK_CHARS - 1 - text.length - end.length));
    return `${text}${lessSure.map((line) => `${line}\n`).join('')}${end}`;
  };
  if (findings.length === 0) return whole([...head, withoutFindings(change), ...notListed(change), '', ''].join('\n'));
  const count = `${complete ? '' : 'At least '}${plural(findings.length, 'finding')} that this change opens or touches: ${severityCounts(findings)}. A finding is a place to check, not a proven bug.`;
  const before = [...head, count, ...notListed(change), '', ''].join('\n');
  const task = `${taskLines('check')}\n\n`;
  const named = sizeOf([...change.undecided, ...change.held.slice(0, RESERVED.held)].map(lessSureLine));
  const reserve = sizeOf(lessSureLines(change, Infinity, Math.min(RESERVED.lines, named)));
  const listed = findingLines(change, MAX_CHECK_CHARS - 1 - before.length - task.length - end.length - reserve);
  return whole(`${before}${listed.map((line) => `${line}\n`).join('')}${task}`);
}
