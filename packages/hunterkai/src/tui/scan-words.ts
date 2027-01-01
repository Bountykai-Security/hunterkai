/**
 * A scan in plain words: what it is doing, which code it read, and what a person should know about
 * the result before they rely on it.
 *
 * A result can look clean because nothing was read. So the files of code that were not read in full
 * are named, each with its reason, and a scan that checked nothing says so.
 *
 * @module
 */

import { unfollowedFrameworks } from '../handover/document.js';
import type { CoverageLedger, FileKind, FileRow, PartialReason, ProgressParams, ProgressPhase, SkipRule } from '../types.js';
import { displayLine } from './sanitize.js';

/** What the engine does in each phase. */
const PHASES: Readonly<Record<ProgressPhase, string>> = {
  // The engine looks for the files from its start on, and says so when it has them.
  started: 'Looking for the files',
  universe: 'Looking for the files',
  parse: 'Reading the code',
  lower: 'Working out what the code does',
  bind: 'Connecting the files with each other',
  taint: 'Following outside data through the code',
  misuse: 'Looking for risky calls and settings',
  tier: 'Sorting what was found',
  write: 'Saving the result',
  done: 'Saving the result',
};

/** Said of a folder that cannot be scanned as a whole, such as a home folder, with the way on. */
export const HOLDS_RECORDS =
  'HunterKai keeps its own records in this folder, so it cannot scan it as a whole. ' +
  'To scan a project, type /scan and its path, or start HunterKai in its folder.';

/** What the engine is doing now, with how far it is where it says so: `Reading the code: 120 of 480 files`. */
export function progressWords(progress: Pick<ProgressParams, 'phase' | 'done' | 'total'>): string {
  const { phase, done, total } = progress;
  const words = Object.hasOwn(PHASES, phase) ? PHASES[phase] : 'Working';
  if (total === null || total === 0) return words;
  return `${words}: ${done} of ${total}${phase === 'parse' ? ' files' : ''}`;
}

/** What the engine says while it scans. */
export type ScanReport = Pick<ProgressParams, 'phase' | 'done' | 'total'>;

/** A scan that is running, as far as the engine has told. */
export interface RunningScan {
  /** The name of the folder, escaped. */
  readonly folder: string;
  /** When it began, in milliseconds. */
  readonly startedAt: number;
  /** What the engine said last. */
  readonly report: ScanReport;
  /** How many files the engine found, and how many of how many it read, as far as it said so: later stages do not repeat it. */
  readonly found?: number;
  readonly read?: Pick<ScanReport, 'done' | 'total'>;
  /** The engine is done, and this is what the app does with the result. */
  readonly after?: string;
}

/** A scan that begins now. */
export function startScan(folder: string, startedAt: number): RunningScan {
  return { folder, startedAt, report: { phase: 'started', done: 0, total: null } };
}

/** `scan` after another report. One of a phase that this version does not know changes nothing. */
export function withReport(scan: RunningScan, { phase, done, total }: ScanReport): RunningScan {
  if (!Object.hasOwn(PHASES, phase)) return scan;
  return {
    ...scan,
    report: { phase, done, total },
    ...(phase === 'universe' ? { found: done } : {}),
    ...(phase === 'parse' ? { read: { done, total } } : {}),
  };
}

/**
 * The stages of a scan in the order in which the engine reports them. It follows the data while it says
 * that it connects the files, and it reports the working out of the code when that is done already: on
 * the screen those are one stage.
 */
const STAGES: ReadonlyArray<{ readonly words: string; readonly phases: readonly ProgressPhase[] }> = [
  { words: PHASES.universe, phases: ['started', 'universe'] },
  { words: PHASES.parse, phases: ['parse'] },
  { words: PHASES.taint, phases: ['lower', 'bind', 'taint'] },
  { words: PHASES.misuse, phases: ['misuse'] },
  { words: PHASES.tier, phases: ['tier'] },
  { words: PHASES.write, phases: ['write', 'done'] },
];

/** A stage of a scan, as the screen lists it. */
export interface ScanStage {
  readonly words: string;
  readonly state: 'finished' | 'running' | 'waiting';
  /** What the engine counted in it: `120 of 480 files`. */
  readonly count?: string;
}

/** Every stage of a scan, with how far the engine says it is. */
export function scanStages({ report, found, read }: RunningScan): ScanStage[] {
  const at = STAGES.findIndex(({ phases }) => phases.includes(report.phase));
  // The last report of a stage can say that all of it is done, before the next stage begins.
  const whole = report.phase === 'done' || (STAGES[at]?.phases.at(-1) === report.phase && report.total !== null && report.done >= report.total);
  return STAGES.map(({ words, phases }, i) => {
    const state = i < at || (i === at && whole) ? 'finished' : i === at ? 'running' : 'waiting';
    const count = phases.includes('universe') ? found : phases.includes('parse') ? read?.total : undefined;
    if (count === undefined || count === null || count === 0) return { words, state };
    // The engine goes on to the next stage without a last count of this one.
    return { words, state, count: `${state === 'running' && read !== undefined ? `${read.done} of ` : ''}${files(count)}` };
  });
}

/**
 * How much of its work the engine says is done, from 0 to 1. Only the reading of the code is counted
 * while it goes on; of every other stage nobody knows how long it takes.
 */
export function shareDone({ report: { phase, done, total } }: RunningScan): number | undefined {
  if (phase === 'done') return 1;
  if (phase !== 'parse' || total === null || total === 0) return undefined;
  return Math.min(1, Math.max(0, done / total));
}

/** How long something has taken so far: `0:04`, `12:30`, `1:02:05`. */
export function clockWords(ms: number): string {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  const two = (n: number): string => String(n).padStart(2, '0');
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor(seconds / 60) % 60;
  return `${hours > 0 ? `${hours}:${two(minutes)}` : minutes}:${two(seconds % 60)}`;
}

/** A file of code that was not read in full, and why. Both are escaped. */
export interface UnreadFile {
  readonly path: string;
  readonly why: string;
}

/** Files of code that a rule left out, and which rule: `3 minified`. */
export interface LeftOut {
  readonly count: number;
  readonly why: string;
}

/** Which code a scan read. */
export interface ScanReading {
  /** Files of Python, JavaScript and TypeScript, Vue and Svelte components included. */
  readonly code: number;
  /** Those read only in part, or not at all because something went wrong. */
  readonly unread: readonly UnreadFile[];
  /** Of those, the ones of which nothing was read. */
  readonly failed: number;
  /** Files of code left out by a rule, such as minified code, by the reason. */
  readonly leftOut: readonly LeftOut[];
  /** Folders that HunterKai could not look into, so that nobody knows what they hold, each with its reason. */
  readonly closed: readonly UnreadFile[];
  /** Folders left out as a whole, such as installed packages, each with its reason. */
  readonly folders: readonly UnreadFile[];
  /** Files of other kinds that were not read. */
  readonly otherFiles: number;
  /** Settings for HunterKai that the folder brings itself, and that did not count because it is not trusted. */
  readonly ignoredSettings: number;
  /** What failed in the scan, one sentence for each stage: findings can be missing then. Escaped. */
  readonly failures: readonly string[];
  /** Decisions to close a finding that do not count any more. */
  readonly lapsed: number;
  /** What the counts of the scan do not say, as the engine says it beside them. */
  readonly notices: readonly string[];
}

const PARTLY: Readonly<Record<PartialReason, string>> = {
  // The parser also stops at some valid TypeScript and JSX, so this never says that the code is wrong.
  'parse-errors': "read only in part: it has code that HunterKai's parser could not read",
  'depth-limit': 'read only in part: the code is nested too deeply',
  'unsupported-constructs': 'read only in part: it uses syntax that HunterKai does not know',
};

/** Reasons to leave a file out that a person has to know about: nobody decided them on purpose. */
const SKIPPED: Readonly<Partial<Record<SkipRule, string>>> = {
  'too-large': 'not read: the file is too large',
  binary: 'not read: it does not look like text',
  unreadable: 'not read: the file could not be opened',
  'lfs-pointer': 'not read: its content is in Git LFS and not here',
};

/** Rules that leave code out on purpose, in words that go on from a number of files. */
const LEFT_OUT: Readonly<Partial<Record<SkipRule, string>>> = {
  generated: 'generated',
  minified: 'minified',
  vendored: 'from installed packages',
  'git-ignored': 'named in .gitignore',
  'user-exclude': 'excluded in your settings',
  submodule: 'in a repository of its own',
  symlink: 'only a link',
  'out-of-tree-symlink': 'a link that leads out of this folder',
};

/** The same for a whole folder. */
const FOLDER_LEFT_OUT: Readonly<Partial<Record<SkipRule, string>>> = { ...LEFT_OUT, vendored: 'installed packages', submodule: 'a repository of its own' };

/** Stages in which a file that reaches a limit is lost whole: no later stage sees it. */
const LOSES_THE_FILE: ReadonlySet<string> = new Set(['universe', 'worker', 'parse', 'analysis']);

/** True for a file of Python, JavaScript or TypeScript, Vue and Svelte components included. */
export function isCode(kind: FileKind): boolean {
  return typeof kind === 'object' || kind === 'vue' || kind === 'svelte';
}

/** Why HunterKai does not know what is in a folder. Its row stands for the whole folder, and is of no kind of code. */
export function closedBecause(row: FileRow): string | undefined {
  if (isCode(row.kind)) return undefined;
  if (row.status === 'capped') return 'there are more files than HunterKai looks at';
  return row.status === 'skipped' && row.rule === 'unreadable' ? 'it could not be opened' : undefined;
}

/** Why a file of code was not read in full, or `undefined` when it was, or was left out on purpose. */
function unreadBecause(row: FileRow): string | undefined {
  switch (row.status) {
    case 'partial':
      return Object.hasOwn(PARTLY, row.reason) ? PARTLY[row.reason] : 'read only in part';
    case 'crashed':
      return 'not read: reading it failed';
    case 'capped':
      return LOSES_THE_FILE.has(row.stage) ? 'not read: the analysis of it did not finish' : 'read only in part: it reached a limit of work';
    case 'skipped':
      return SKIPPED[row.rule];
    case 'not-analysed':
      return 'not read';
    case 'analysed':
      return undefined;
  }
}

/** Why a rule left a file out, or with `folder` a whole folder: `not read: minified`. */
export function leftOutBecause(rule: SkipRule | undefined, folder = false): string {
  if (rule === undefined) return 'not read';
  return SKIPPED[rule] ?? `not read: ${(folder ? FOLDER_LEFT_OUT : LEFT_OUT)[rule] ?? 'left out by a rule'}`;
}

/** Why a file was not read in full, for a list that also names what was left out on purpose. */
export function notReadBecause(row: FileRow): string {
  return unreadBecause(row) ?? leftOutBecause(row.status === 'skipped' ? row.rule : undefined);
}

/** How many files each reason left out, the most first. */
function countReasons(rows: readonly FileRow[]): LeftOut[] {
  const counts = new Map<string, number>();
  for (const row of rows) {
    if (row.status !== 'skipped' || unreadBecause(row) !== undefined) continue;
    const why = LEFT_OUT[row.rule] ?? 'left out by a rule';
    counts.set(why, (counts.get(why) ?? 0) + 1);
  }
  return [...counts].map(([why, count]) => ({ count, why })).sort((a, b) => b.count - a.count || (a.why < b.why ? -1 : 1));
}

/** States of a decision that does not count any more: the finding it closed is open again. */
const LAPSED: ReadonlySet<string> = new Set(['lapsed-cone-changed', 'lapsed-scope-changed']);

/** Frameworks named in one sentence, at most. */
const MAX_FRAMEWORKS = 8;

/**
 * The sentences that the engine puts beside the counts of a scan because the counts alone would
 * mislead (`scan_notices` of `hunterkai_report`): what failed, and the frameworks it does not follow,
 * from the rows they come from. They are in the summary of a scan only when it ends, and its ledger is
 * kept. `failures` is escaped.
 */
function noticesOf(ledger: Pick<CoverageLedger, 'frameworks'>, failures: readonly string[]): string[] {
  const names = [...new Set(unfollowedFrameworks(ledger))].sort();
  const more = names.length - MAX_FRAMEWORKS;
  const parts = [...names.slice(0, MAX_FRAMEWORKS), ...(more > 0 ? [`${more} more`] : [])];
  const last = parts.pop();
  const listed = parts.length === 0 ? last : `${parts.join(', ')} and ${last}`;
  return [
    ...failures,
    ...(listed === undefined ? [] : [`Request data entering through ${displayLine(listed, 500)} is not followed, so flows from those requests are not checked.`]),
  ];
}

/** Which code a scan read, and what else its ledger says about the result. `failures` is what its coverage says that failed. */
export function readingOf(ledger: Pick<CoverageLedger, 'files' | 'skipped_dirs' | 'config' | 'frameworks'>, failed: readonly string[] = []): ScanReading {
  const failures = failed.map((failure) => displayLine(failure, 1000));
  const code = ledger.files.filter((row) => isCode(row.kind));
  const unread = code.flatMap((row) => {
    const why = unreadBecause(row);
    const read = row.status === 'partial' || (row.status === 'capped' && !LOSES_THE_FILE.has(row.stage));
    return why === undefined ? [] : [{ path: displayLine(row.path, 300), why, read }];
  });
  return {
    code: code.length,
    unread: unread.map(({ path, why }) => ({ path, why })),
    failed: unread.filter(({ read }) => !read).length,
    leftOut: countReasons(code),
    closed: ledger.files.flatMap((row) => {
      const why = closedBecause(row);
      return why === undefined ? [] : [{ path: row.path === '.' ? 'a part of this folder' : displayLine(row.path, 300), why }];
    }),
    // What Git keeps for itself is nobody's code.
    folders: ledger.skipped_dirs
      .filter(({ rule }) => rule !== 'vcs-metadata')
      .map(({ path, rule }) => ({ path: displayLine(path, 300), why: FOLDER_LEFT_OUT[rule] ?? 'left out by a rule' })),
    otherFiles: ledger.files.filter((row) => !isCode(row.kind) && closedBecause(row) === undefined && (row.status === 'skipped' || row.status === 'not-analysed')).length,
    ignoredSettings: ledger.config.filter((row) => row.state === 'ignored-untrusted').length,
    failures,
    lapsed: ledger.config.filter((row) => LAPSED.has(row.state)).length,
    notices: noticesOf(ledger, failures),
  };
}

/** True when a scan read no code at all, so that no findings say nothing. */
export function nothingChecked(reading: ScanReading): boolean {
  return reading.code - leftOutCount(reading) - reading.failed <= 0;
}

function leftOutCount({ leftOut }: ScanReading): number {
  return leftOut.reduce((sum, { count }) => sum + count, 0);
}

function files(n: number): string {
  return `${n} file${n === 1 ? '' : 's'}`;
}

/** Files or folders named in one sentence, at most. */
const MAX_NAMED = 2;

/** The first of them, each with its reason, and how many more there are. */
function named(list: readonly UnreadFile[]): string {
  const more = list.length > MAX_NAMED ? ` and ${list.length - MAX_NAMED} more: /coverage lists them` : '';
  return `${list.slice(0, MAX_NAMED).map(({ path, why }) => `${path} (${why})`).join(', ')}${more}`;
}

/** Which code was read, in a few sentences. The first files that were not are named with their reason. */
export function readingWords(reading: ScanReading): string {
  const { closed } = reading;
  return `${codeWords(reading)}${closed.length === 0 ? '' : ` HunterKai could not look into ${named(closed)}. Findings can be missing there.`}`;
}

function codeWords(reading: ScanReading): string {
  const { code, unread, leftOut, folders } = reading;
  if (code === 0) {
    return `Nothing was checked: there is no Python, JavaScript or TypeScript code in this folder${folders.length === 0 ? '' : `, apart from what HunterKai leaves out: ${named(folders)}`}.`;
  }
  const leftOutFiles = leftOutCount(reading);
  const checked = code - leftOutFiles;
  const reasons = leftOut.map(({ count, why }) => (leftOut.length === 1 ? why : `${count} ${why}`)).join(', ');
  if (checked === 0) return `Nothing was checked: HunterKai leaves out ${leftOutFiles === 1 ? 'the only file' : `all ${leftOutFiles} files`} of code here (${reasons}).`;
  const left = leftOutFiles === 0 ? '' : ` ${files(leftOutFiles)} of code ${leftOutFiles === 1 ? 'was' : 'were'} left out (${reasons}).`;
  if (unread.length === 0) return `${checked === 1 ? 'The 1 file of code was read.' : `All ${checked} files of code were read.`}${left}`;
  if (nothingChecked(reading)) return `Nothing was checked: no file of code could be read. ${named(unread)}.${left}`;
  const full = checked - unread.length;
  const read = full === 0 ? 'No file of code was read in full.' : `${full} of ${files(checked)} of code ${full === 1 ? 'was' : 'were'} read in full.`;
  return `${read} Findings can be missing in ${named(unread)}.${left}`;
}

/** `0.3 seconds`, from the milliseconds the engine measured. */
export function secondsWords(ms: number): string {
  if (ms < 100) return 'less than 0.1 seconds';
  return `${secondsOf(ms)} seconds`;
}

function secondsOf(ms: number): string {
  return ms < 10_000 ? (ms / 1000).toFixed(1) : String(Math.round(ms / 1000));
}

/**
 * How much code a scan read and how long that took, for the edge of a heading: `214 files · 1.8 s`. The
 * files are left out when some were not read in full, because that takes a sentence.
 */
export function measuredWords(reading: ScanReading | undefined, ms: number | undefined): string {
  const checked = reading === undefined || reading.unread.length > 0 || reading.closed.length > 0 ? 0 : reading.code - leftOutCount(reading);
  return [...(checked > 0 ? [files(checked)] : []), ...(ms === undefined ? [] : [ms < 100 ? 'under 0.1 s' : `${secondsOf(ms)} s`])].join(' · ');
}

/** When something was, in the time of this computer: `24 December at 15:41`. */
export function whenWords(then: Date): string {
  const two = (n: number): string => String(n).padStart(2, '0');
  return `${then.getDate()} ${then.toLocaleString('en-GB', { month: 'long' })} at ${two(then.getHours())}:${two(then.getMinutes())}`;
}

/** Everything that was not read, at most `limit` files and folders of a kind, below a sentence about all of it. */
export function coverageLines(reading: ScanReading, limit: number): string[] {
  const { unread, closed, folders, otherFiles } = reading;
  const list = (title: string, items: readonly UnreadFile[]): string[] => [
    '',
    title,
    ...items.slice(0, limit).map(({ path, why }) => `  ${path}: ${why}`),
    ...(items.length > limit ? [`  and ${items.length - limit} more`] : []),
  ];
  return [
    readingWords(reading),
    ...reading.notices,
    ...(unread.length > MAX_NAMED ? list('Files that were not read in full:', unread) : []),
    ...(closed.length > MAX_NAMED ? list('Folders that HunterKai could not look into:', closed) : []),
    ...(folders.length > 0 ? list('Folders that HunterKai leaves out:', folders) : []),
    ...(otherFiles > 0 ? ['', `${files(otherFiles)} of other kinds ${otherFiles === 1 ? 'was' : 'were'} not read.`] : []),
    '',
    'HunterKai does not find every weakness: code that was read can still have one.',
  ];
}
