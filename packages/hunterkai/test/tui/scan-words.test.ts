/** A scan in plain words: its progress, and which code it read. */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { keyRows } from '../../src/tui/key-hints.js';
import { nextStep, type NextStep } from '../../src/tui/next-step.js';
import { isDisplaySafe } from '../../src/tui/sanitize.js';
import {
  clockWords,
  coverageLines,
  nothingChecked,
  progressWords,
  readingOf,
  readingWords,
  scanStages,
  shareDone,
  startScan,
  whenWords,
  withReport,
  type RunningScan,
  type ScanReading,
  type ScanReport,
} from '../../src/tui/scan-words.js';
import { PROGRESS_PHASES, SKIP_RULES, type DirRow, type FileRow, type ProgressPhase } from '../../src/types.js';
import { analysed, ledger } from '../handover/support/handover-fakes.js';

const python = { source: 'python' } as const;
const row = (path: string, status: object, kind: FileRow['kind'] = python): FileRow => ({ path, kind, size: 10, ...status }) as FileRow;
const words = (...files: FileRow[]): string => readingWords(readingOf(ledger(files)));

describe('the progress of a scan', () => {
  it('has words for every phase, and counts only where there is a total', () => {
    for (const phase of PROGRESS_PHASES) assert.match(progressWords({ phase, done: 1, total: null }), /^[A-Z][a-z ]+$/, phase);
    assert.equal(progressWords({ phase: 'started', done: 0, total: null }), 'Looking for the files');
    assert.equal(progressWords({ phase: 'parse', done: 120, total: 480 }), 'Reading the code: 120 of 480 files');
    assert.equal(progressWords({ phase: 'taint', done: 3, total: 9 }), 'Following outside data through the code: 3 of 9');
    assert.equal(progressWords({ phase: 'a-newer-phase' as ProgressPhase, done: 1, total: 2 }), 'Working: 1 of 2');
  });
});

describe('the stages of a running scan', () => {
  /** A scan of which the engine has said this much. */
  const after = (...reports: ScanReport[]): RunningScan => reports.reduce(withReport, startScan('project', 0));
  /** `√ Looking for the files (214 files)` for every stage. */
  const listed = (scan: RunningScan): string[] =>
    scanStages(scan).map(({ words, state, count }) => `${{ finished: '√', running: '■', waiting: '·' }[state]} ${words}${count === undefined ? '' : ` (${count})`}`);
  const STARTED: ScanReport = { phase: 'started', done: 0, total: null };
  const FOUND: ScanReport = { phase: 'universe', done: 214, total: 214 };

  it('are ticked when the engine is done with them, and carry what it counted', () => {
    assert.deepEqual(listed(after(STARTED)), [
      '■ Looking for the files',
      '· Reading the code',
      '· Following outside data through the code',
      '· Looking for risky calls and settings',
      '· Sorting what was found',
      '· Saving the result',
    ]);
    assert.equal(listed(after(STARTED, FOUND))[0], '√ Looking for the files (214 files)');
    assert.deepEqual(listed(after(STARTED, FOUND, { phase: 'parse', done: 120, total: 180 })).slice(0, 3), [
      '√ Looking for the files (214 files)',
      '■ Reading the code (120 of 180 files)',
      '· Following outside data through the code',
    ]);
    // The engine says nothing more about the reading when it goes on with the next stage.
    assert.deepEqual(listed(after(STARTED, FOUND, { phase: 'parse', done: 170, total: 180 }, { phase: 'lower', done: 180, total: 180 })), [
      '√ Looking for the files (214 files)',
      '√ Reading the code (180 files)',
      '■ Following outside data through the code',
      '· Looking for risky calls and settings',
      '· Sorting what was found',
      '· Saving the result',
    ]);
    assert.equal(listed(after(STARTED, FOUND, { phase: 'tier', done: 0, total: 37 }))[4], '■ Sorting what was found', 'a count that never moves is not shown');
    assert.ok(listed(after(STARTED, FOUND, { phase: 'done', done: 214, total: 214 })).every((stage) => stage.startsWith('√ ')));
  });

  it('know every phase of the engine, and go on where they are at one they do not know', () => {
    for (const phase of PROGRESS_PHASES) assert.ok(scanStages(after({ phase, done: 1, total: 2 })).some(({ state }) => state !== 'waiting'), phase);
    const reading = after(STARTED, { phase: 'parse', done: 1, total: 2 });
    assert.equal(withReport(reading, { phase: 'a-newer-phase' as ProgressPhase, done: 1, total: 2 }), reading);
    assert.ok(scanStages(after({ phase: 'parse', done: 0, total: 0 })).every(({ count }) => count === undefined), 'nothing to read is no count');
  });

  it('have a share only while the engine counts', () => {
    const share = (phase: ProgressPhase, done: number, total: number | null): number | undefined => shareDone(after({ phase, done, total }));
    assert.equal(share('parse', 0, 480), 0);
    assert.equal(share('parse', 120, 480), 0.25);
    assert.equal(share('done', 7, 7), 1);
    assert.equal(share('parse', 9, 0), undefined);
    for (const phase of PROGRESS_PHASES) if (phase !== 'parse' && phase !== 'done') assert.equal(share(phase, 1, 2), undefined, phase);
  });

  it('come with the time that has passed', () => {
    assert.deepEqual([0, 4_999, 60_000, 754_000, 3_725_000, -5].map(clockWords), ['0:00', '0:04', '1:00', '12:34', '1:02:05', '0:00']);
  });
});

describe('which code a scan read', () => {
  it('says so in one sentence when it read all of it', () => {
    assert.equal(words(analysed('a.py')), 'The 1 file of code was read.');
    assert.equal(words(analysed('a.py'), row('b.vue', { status: 'analysed' }, 'vue'), row('README.md', { status: 'not-analysed', what: 'other' }, 'other')), 'All 2 files of code were read.');
    assert.equal(
      words(analysed('a.py'), row('app.min.js', { status: 'skipped', rule: 'minified' }), row('gen.py', { status: 'skipped', rule: 'generated' })),
      'The 1 file of code was read. 2 files of code were left out (1 generated, 1 minified).',
    );
  });

  it('gives the rule that left a file out as the reason, and no other', () => {
    const skipped = (rule: string, ...names: string[]): FileRow[] => names.map((name) => row(name, { status: 'skipped', rule }));
    assert.equal(words(analysed('a.py'), ...skipped('git-ignored', 'b.py')), 'The 1 file of code was read. 1 file of code was left out (named in .gitignore).');
    assert.equal(
      words(analysed('a.py'), ...skipped('symlink', 'b.py'), ...skipped('user-exclude', 'c.py', 'd.py')),
      'The 1 file of code was read. 3 files of code were left out (2 excluded in your settings, 1 only a link).',
    );
    // Nobody left these out on purpose, so findings can be missing in them.
    assert.match(words(analysed('a.py'), ...skipped('lfs-pointer', 'b.py')), /Findings can be missing in b\.py \(not read: its content is in Git LFS and not here\)\.$/);
  });

  it('never calls a folder read that it could not look into', () => {
    const closed = row('private', { status: 'skipped', rule: 'unreadable' }, 'other');
    assert.equal(
      words(analysed('a.py'), closed),
      'The 1 file of code was read. HunterKai could not look into private (it could not be opened). Findings can be missing there.',
    );
    const full = row('.', { status: 'capped', stage: 'universe', bound: 'max_entries=1000000' }, 'other');
    assert.equal(
      words(analysed('a.py'), full),
      'The 1 file of code was read. HunterKai could not look into a part of this folder (there are more files than HunterKai looks at). Findings can be missing there.',
    );
    assert.match(words(closed), /^Nothing was checked: there is no Python.* HunterKai could not look into private/);
  });

  it('names the files it did not read in full, each with its reason', () => {
    assert.equal(
      words(analysed('a.py'), row('b.py', { status: 'partial', reason: 'parse-errors', ranges: [] })),
      "1 of 2 files of code was read in full. Findings can be missing in b.py (read only in part: it has code that HunterKai's parser could not read).",
    );
    const reading = readingOf(
      ledger([
        analysed('a.py'),
        row('b.py', { status: 'crashed', detail: 'x' }),
        row('c.py', { status: 'capped', stage: 'taint', bound: 'work' }),
        row('d.py', { status: 'skipped', rule: 'too-large' }),
        row('e.py', { status: 'skipped', rule: 'unreadable' }),
      ]),
    );
    assert.equal(
      readingWords(reading),
      '1 of 5 files of code was read in full. Findings can be missing in b.py (not read: reading it failed), c.py (read only in part: it reached a limit of work) and 2 more: /coverage lists them.',
    );
    assert.equal(nothingChecked(reading), false);
    assert.deepEqual(coverageLines(reading, 3), [
      readingWords(reading),
      '',
      'Files that were not read in full:',
      '  b.py: not read: reading it failed',
      '  c.py: read only in part: it reached a limit of work',
      '  d.py: not read: the file is too large',
      '  and 1 more',
      '',
      'HunterKai does not find every weakness: code that was read can still have one.',
    ]);
  });

  it('says which folders it leaves out, and how many files of other kinds there are', () => {
    const folder = (path: string, rule: DirRow['rule'], files = 0): DirRow => ({ path, rule, files });
    const skipped_dirs = [folder('.git', 'vcs-metadata', 90), folder('node_modules', 'vendored', 1200), folder('build', 'git-ignored')];
    const files = [row('README.md', { status: 'skipped', rule: 'unsupported-language' }, 'other'), row('page.html', { status: 'not-analysed', what: 'template' }, 'template')];
    const lines = coverageLines(readingOf(ledger([analysed('a.py'), ...files], { skipped_dirs })), 10);
    assert.deepEqual(lines, [
      'The 1 file of code was read.',
      '',
      'Folders that HunterKai leaves out:',
      '  node_modules: installed packages',
      '  build: named in .gitignore',
      '',
      '2 files of other kinds were not read.',
      '',
      'HunterKai does not find every weakness: code that was read can still have one.',
    ]);
    // Code can lie in them, so "there is no code" would not be true.
    assert.equal(
      readingWords(readingOf(ledger([], { skipped_dirs }))),
      'Nothing was checked: there is no Python, JavaScript or TypeScript code in this folder, apart from what HunterKai leaves out: node_modules (installed packages), build (named in .gitignore).',
    );
  });

  it('never lets a scan that read nothing look like a clean one', () => {
    assert.equal(words(), 'Nothing was checked: there is no Python, JavaScript or TypeScript code in this folder.');
    assert.match(words(row('notes.md', { status: 'not-analysed', what: 'other' }, 'other')), /^Nothing was checked: there is no/);
    assert.equal(words(row('a.py', { status: 'crashed', detail: 'x' })), 'Nothing was checked: no file of code could be read. a.py (not read: reading it failed).');
    assert.equal(words(row('a.min.js', { status: 'skipped', rule: 'minified' })), 'Nothing was checked: HunterKai leaves out the only file of code here (minified).');
    assert.equal(
      words(row('a.min.js', { status: 'skipped', rule: 'minified' }), row('b.py', { status: 'skipped', rule: 'git-ignored' }), row('c.py', { status: 'skipped', rule: 'git-ignored' })),
      'Nothing was checked: HunterKai leaves out all 3 files of code here (2 named in .gitignore, 1 minified).',
    );
    // The worker that reads a file stopped, or could not be started: no later stage saw the file.
    for (const stage of ['universe', 'worker', 'parse', 'analysis']) {
      const lost = row('a.py', { status: 'capped', stage, bound: 'an analysis worker could not be started (No such file or directory)' });
      assert.equal(words(lost), 'Nothing was checked: no file of code could be read. a.py (not read: the analysis of it did not finish).');
      assert.equal(nothingChecked(readingOf(ledger([lost]))), true);
      assert.equal(words(analysed('b.py'), lost), '1 of 2 files of code was read in full. Findings can be missing in a.py (not read: the analysis of it did not finish).');
    }
    for (const files of [[], [row('a.py', { status: 'crashed', detail: 'x' })], [row('a.min.js', { status: 'skipped', rule: 'vendored' })]]) {
      assert.equal(nothingChecked(readingOf(ledger(files))), true);
    }
    assert.equal(words(row('a.py', { status: 'partial', reason: 'depth-limit', ranges: [] })), 'No file of code was read in full. Findings can be missing in a.py (read only in part: the code is nested too deeply).');
  });

  it('counts every file of code once, whatever happened to it', () => {
    const files = SKIP_RULES.map((rule, i) => row(`f${i}.py`, { status: 'skipped', rule }));
    const reading: ScanReading = readingOf(ledger(files));
    assert.equal(reading.code, SKIP_RULES.length);
    assert.equal(reading.leftOut.reduce((sum, { count }) => sum + count, 0) + reading.unread.length, SKIP_RULES.length);
    assert.doesNotMatch(readingWords(reading), /undefined/);
  });

  it('counts the settings a folder brings itself that did not count', () => {
    const config = [{ path: '.hunterkai/baseline.json', state: 'ignored-untrusted' }, { path: '.hunterkai/policy.yaml', state: 'honoured' }];
    assert.equal(readingOf(ledger([], { config })).ignoredSettings, 1);
  });

  it('repeats what the engine says beside the counts, from the rows it comes from', () => {
    const framework = (name: string, modelled = false) => ({ name, family: 'python' as const, modelled });
    const failure = 'The search for data flows failed, so only local rules were checked and findings may be missing.';
    const notices = (more: Parameters<typeof ledger>[1], failures?: readonly string[]): readonly string[] => readingOf(ledger([analysed('a.py')], more), failures).notices;
    assert.deepEqual(notices({ frameworks: [framework('Flask', true)] }), []);
    assert.deepEqual(notices({ frameworks: [framework('Koa')] }), ['Request data entering through Koa is not followed, so flows from those requests are not checked.']);
    assert.deepEqual(notices({ frameworks: [framework('Pyramid'), framework('Koa'), framework('Hono'), framework('Koa')] }, [failure]), [
      failure,
      'Request data entering through Hono, Koa and Pyramid is not followed, so flows from those requests are not checked.',
    ]);
    const many = Array.from({ length: 10 }, (_, i) => framework(`Web${i}`));
    assert.match(notices({ frameworks: many }).join(), /through Web0, Web1, Web2, Web3, Web4, Web5, Web6, Web7 and 2 more is not followed/);
    assert.ok(isDisplaySafe(notices({ frameworks: [framework('a\u001b[2J\u202eb')] }).join()));

    const reading = readingOf(ledger([analysed('a.py')], { frameworks: [framework('Koa')] }));
    assert.deepEqual(coverageLines(reading, 3).slice(0, 2), ['The 1 file of code was read.', reading.notices[0]], '/coverage says it as well');
  });

  it('counts the decisions that do not count any more as the summary of a scan does', () => {
    const states = ['lapsed-cone-changed', 'lapsed-scope-changed', 'lapsed-policy-changed', 'honoured', 'ignored-untrusted'];
    assert.equal(readingOf(ledger([], { config: states.map((state) => ({ path: `.hunterkai/${state}`, state })) })).lapsed, 2);
  });

  it('says when a scan was made in the time of this computer', () => {
    assert.equal(whenWords(new Date(2026, 11, 4, 9, 5)), '4 December at 09:05');
    assert.equal(whenWords(new Date(2026, 0, 31, 23, 59)), '31 January at 23:59');
  });

  it('escapes the names of files', () => {
    assert.match(words(row('a\u001b[2J\u202e.py', { status: 'crashed', detail: 'x' })), /a\\u\{202e\}\.py \(/);
  });
});

const AGAIN = { command: '/scan', does: 'scan this folder again' };

describe('what to do next', () => {
  it('is a scan first, then the findings, and always a way to the commands', () => {
    const next = (scan: 'none' | 'stopped' | 'done', findings: number, toHandOver = findings, agentIsWorking = false, outdated = false): NextStep =>
      nextStep({ scan, findings, ...(toHandOver === 0 ? {} : { giving: 'give them to your coding agent' }), nothingChecked: false, outdated, agentIsWorking, again: AGAIN });
    assert.equal(next('none', 0).enter.command, '/scan');
    assert.deepEqual(next('done', 1).enter, { command: '/findings', does: 'read the finding' });
    assert.equal(next('done', 0).enter.command, '/scan', 'nothing found is not the end');
    assert.equal(next('stopped', 0).enter.does, 'scan this folder again');
    const commands = (step: NextStep): string[] => step.others.map(({ command }) => command);
    assert.deepEqual(commands(next('done', 3)), ['/handover', '/scan', '/help']);
    assert.deepEqual(commands(next('done', 3, 0)), ['/scan', '/help'], 'no finding that an agent gets');
    const changed = next('done', 3, 3, false, true);
    assert.deepEqual([changed.enter.command, ...commands(changed)], ['/scan', '/findings', '/handover', '/help'], 'the code was changed since');
    assert.equal(next('done', 3, 3, true).enter.command, '/handover check', 'an agent has the findings');
    const empty = nextStep({ scan: 'done', findings: 0, nothingChecked: true, outdated: false, agentIsWorking: false, again: AGAIN });
    assert.deepEqual(commands(empty), ['/scan <folder>', '/coverage', '/help'], 'a folder without code: another one can have some');
    for (const scan of ['none', 'stopped', 'done'] as const) {
      for (const findings of [0, 3]) for (const working of [false, true]) assert.ok(commands(next(scan, findings, findings, working)).includes('/help'));
    }
  });
});

describe('scanning again as the next step', () => {
  const step = (command: string, findings: number): NextStep =>
    nextStep({ scan: 'done', findings, nothingChecked: false, outdated: false, agentIsWorking: false, again: { command, does: 'scan shop again' } });

  it('is offered as the command that does it', () => {
    assert.deepEqual(step('/audit ../shop', 0).enter, { command: '/audit ../shop', does: 'scan shop again' });
    assert.deepEqual(step('/audit ../shop', 2).others[0], { command: '/audit ../shop', does: 'scan shop again' });
  });

  it('does not stand there as a command that nobody can read or type', () => {
    for (const command of [`/scan ../${'long/'.repeat(10)}shop`, '/scan "a\u001b[2Jb"', '/scan "a\u202eb"']) {
      assert.equal(step(command, 0).enter.command, command, 'Enter still does it');
      assert.deepEqual(step(command, 2).others.map((action) => action.command), ['/help']);
    }
  });
});

describe('the keys on a screen', () => {
  const hints = [{ key: 'Enter', does: 'read it' }, { key: 'a', does: 'give it to your agent' }, { key: 'f', does: 'find' }, { key: 'Esc', does: 'close' }];
  const text = (rows: ReturnType<typeof keyRows>): string[] => rows.map((r) => r.map(({ key, does }) => `${key} ${does}`).join(' · '));

  it('are never split, and the way back stays when there is no room for all', () => {
    assert.deepEqual(text(keyRows(hints, 80)), ['Enter read it · a give it to your agent · f find · Esc close']);
    assert.deepEqual(text(keyRows(hints, 40)), ['Enter read it · a give it to your agent', 'f find · Esc close']);
    assert.deepEqual(text(keyRows(hints, 40, 1)), ['Enter read it · Esc close']);
    assert.deepEqual(text(keyRows(hints, 12, 1)), ['Esc close']);
  });
});
