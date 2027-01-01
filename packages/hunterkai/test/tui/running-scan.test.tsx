/** A running scan on screen: what it says at every size, and what moves. */

import assert from 'node:assert/strict';
import { afterEach, describe, it, type TestContext } from 'node:test';
import { stripVTControlCharacters } from 'node:util';

import { App } from '../../src/tui/app.js';
import { AppController } from '../../src/tui/app-controller.js';
import { PICTURE_MS, RunningScanView } from '../../src/tui/running-scan.js';
import { startScan, withReport, type RunningScan, type ScanReport } from '../../src/tui/scan-words.js';
import type { ProgressParams } from '../../src/types.js';
import { EVERY_FEATURE, FakeServices, KEYS, NO_MODEL_FEATURES, settle, waitUntil } from '../support/app-fakes.js';
import { renderForTest, stillClock, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

const SIZES = [
  [60, 24],
  [80, 24],
  [100, 30],
  [120, 40],
  [200, 50],
] as const;
const LONG_NAME = `customer-accounts-${'and-their-invoices-'.repeat(3)}service`;

/** A scan of which the engine has said this much. */
function scanAfter(folder: string, ...reports: ScanReport[]): RunningScan {
  return [{ phase: 'universe', done: 1214, total: 1214 } as const, ...reports].reduce(withReport, startScan(folder, Date.now() - 65_000));
}

const READING: ScanReport = { phase: 'parse', done: 312, total: 1104 };
const FOLLOWING: ScanReport = { phase: 'bind', done: 0, total: null };
const FINISHED: ScanReport = { phase: 'done', done: 0, total: null };

function show(scan: RunningScan, columns: number, rows: number, { typing = false, paced = false } = {}): Rendered {
  const ui = renderForTest(<RunningScanView scan={scan} typing={typing} />, columns, rows, { paced });
  opened.push(ui);
  return ui;
}

/** Let the time of day stand still: a scan has then run as long as the test says, on a slow machine too. */
function stillDate(t: TestContext): void {
  const now = Date.now();
  t.mock.method(Date, 'now', () => now);
}

/** The rows of a bar. */
const bars = (frame: string): string[] => frame.split('\n').filter((row) => row.includes('░'));

function assertFits(frame: string, columns: number, rows: number): void {
  const lines = frame.split('\n');
  for (const line of lines) assert.ok([...line].length <= columns, `${[...line].length} columns: ${line}`);
  assert.ok(lines.length < rows, `${lines.length} rows:\n${frame}`);
}

describe('a running scan', () => {
  for (const [columns, rows] of SIZES) {
    it(`says what runs, how far it is and how long it has run at ${columns} by ${rows}`, (t) => {
      stillDate(t);
      const { frame } = show(scanAfter('shop', READING), columns, rows);
      // The box to type in and the status bar need their rows below.
      assertFits(frame(), columns, rows - 6);
      assert.match(frame(), /^ {2}\/\/\/ Hunting in shop +1:05$/m);
      assert.match(frame(), /^ {2}█+░+ {3}28%$/m);
      assert.match(frame(), /^ {2}√ Looking for the files +1214 files$/m);
      assert.match(frame(), /^ {2}■ Reading the code +312 of 1104 files$/m);
      for (const waiting of ['Following outside data through the code', 'Looking for risky calls and settings', 'Sorting what was found', 'Saving the result']) {
        assert.ok(frame().includes(`  · ${waiting}\n`), `${waiting}:\n${frame()}`);
      }
      assert.match(frame(), /Esc +stops the scan/);
      const [bar = ''] = bars(frame());
      assert.equal(bar.replaceAll('░', '').trim().split(' ')[0]?.length, Math.floor((312 / 1104) * (bar.match(/[█░]/g)?.length ?? 0)), 'the bar is as full as the count says');
    });

    it(`shows the whole of a long name at ${columns} by ${rows}`, (t) => {
      stillDate(t);
      const { frame } = show(scanAfter(LONG_NAME, READING), columns, rows);
      assertFits(frame(), columns, rows - 6);
      const text = frame().split('\n').map((row) => row.trim().replace(/ +1:05$/, '')).join('');
      assert.ok(text.includes(LONG_NAME), frame());
    });
  }

  it('gives no number where the engine counts nothing, and the claw mark runs along the bar', async (t) => {
    const clock = stillClock(t);
    const ui = show(scanAfter('shop', READING, FOLLOWING), 80, 24);
    const seen = (): string[] => [...new Set(ui.frames.flatMap(bars))];
    for (let picture = 1; picture <= 8; picture += 1) {
      clock.passed += PICTURE_MS;
      await waitUntil(() => seen().length > picture, () => ui.frame());
    }
    const tracks = seen();
    for (const track of tracks) assert.match(track, /^ {2}░*\/{1,3}░*$/);
    const places = tracks.filter((track) => track.includes('///')).map((track) => track.indexOf('///'));
    assert.deepEqual(places, [...places].sort((a, b) => a - b), 'from left to right');
    assert.ok(new Set(tracks.map((track) => track.length)).size === 1, 'the bar does not change its length');
    assert.doesNotMatch(ui.frame(), /%/);
    assert.match(ui.frame(), /√ Reading the code +1104 files/);
    assert.match(ui.frame(), /■ Following outside data through the code/);
  });

  it('draws at most eight pictures in a second, and one while only the clock moves', async () => {
    const began = performance.now();
    const running = show(scanAfter('shop', READING, FOLLOWING), 80, 24, { paced: true });
    const counting = show(scanAfter('shop', READING), 80, 24, { paced: true });
    const pictures = (ui: Rendered): number => ui.frames.filter((frame) => frame.includes('Hunting')).length;
    await waitUntil(() => pictures(running) > 8, () => running.frame());
    const seconds = (performance.now() - began) / 1000;
    assert.ok(pictures(running) <= 1 + 8 * seconds, `${pictures(running)} in ${seconds} seconds`);
    assert.ok(pictures(counting) <= 1 + seconds, `${pictures(counting)} in ${seconds} seconds`);
  });

  it('keeps to what runs now where the window is low or a command is typed', (t) => {
    stillDate(t);
    for (const [columns, rows, typing] of [
      [80, 24, true],
      [80, 13, false],
      [60, 24, true],
      [60, 12, false],
    ] as const) {
      const { frame } = show(scanAfter('shop', READING), columns, rows, { typing });
      assert.ok(frame().split('\n').length <= 5, frame());
      assert.match(frame(), /\/\/\/ Hunting in shop +1:05/);
      assert.match(frame(), / 28%/);
      assert.match(frame(), /■ Reading the code +312 of 1104 files/);
      assert.doesNotMatch(frame(), /Saving the result/);
      assert.equal(/Esc +stops the scan/.test(frame()), !typing, 'Esc clears what is typed first');
    }
    const { frame } = show(scanAfter('shop', READING), 80, 18);
    assert.ok(frame().split('\n').length <= 11, frame());
    assert.match(frame(), /Saving the result/, 'the empty rows go first');
  });

  it('says what runs in a window that is almost shut', () => {
    const letters = (text: string): string => text.replace(/\s/g, '');
    for (const [words, ...reports] of [
      ['Looking for the files'],
      ['Reading the code', READING],
      ['Following outside data through the code', READING, FOLLOWING],
      ['Saving the result', READING, FOLLOWING, FINISHED],
    ] as const) {
      for (let columns = 1; columns <= 12; columns += 1) {
        const { frame } = show(scanAfter('shop', ...reports), columns, 24);
        // Its words are broken here and there. An error, which ends the app, would stand in their place.
        assert.ok(letters(frame()).includes(letters(words)), `at ${columns} columns:\n${frame()}`);
      }
    }
  });
});

describe('a running scan in the app', () => {
  /** The app during a scan that ends when `release` is called. */
  async function scanning(columns: number, rows: number, { paced = false } = {}) {
    const services = new FakeServices();
    services.repo = { ...services.repo, root: `/work/${LONG_NAME}` };
    services.cwd = services.repo.root;
    let release: () => void = () => undefined;
    services.scanGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const controller = new AppController(services, { version: '0.1.0', features: NO_MODEL_FEATURES });
    const ui = renderForTest(<App controller={controller} services={services} />, columns, rows, { paced });
    opened.push(ui);
    await controller.start();
    await settle();
    await ui.submit('/scan');
    const until = (text: string | RegExp) => waitUntil(() => (typeof text === 'string' ? ui.frame().includes(text) : text.test(ui.frame())), () => ui.frame());
    await until('Reading the code');
    /** The part of a frame that is drawn again and again. */
    const live = (frame = ui.frame()): string => frame.slice(frame.lastIndexOf('> /scan') + '> /scan\n'.length);
    return { ui, services, controller, release, until, live };
  }

  for (const [columns, rows] of [
    [60, 24],
    [80, 24],
    [120, 30],
  ] as const) {
    it(`leaves room for the menu of the commands at ${columns} by ${rows}`, async () => {
      const { ui, live, until } = await scanning(columns, rows);
      assertFits(live(), columns, rows);
      assert.match(live(), /Saving the result/);
      const from = ui.frames.length;
      await ui.type('/');
      await until('for more');
      await settle(2 * PICTURE_MS);
      await ui.type(KEYS.escape, 60);
      await ui.type(KEYS.escape, 60);
      await until('Saving the result');
      for (const frame of ui.frames.slice(from)) assertFits(live(frame), columns, rows);
    });
  }

  it('goes on when the window is dragged almost shut', async () => {
    const { ui, live, release, until } = await scanning(80, 24);
    for (const columns of [9, 5, 1]) {
      ui.resize(columns, 24);
      await settle();
      assert.ok(live().includes('╭'), `at ${columns} columns the app is gone:\n${ui.frame()}`);
    }
    ui.resize(80, 24);
    await until(/^ {2}█+░+ {3}25%$/m);
    release();
    await until('Enter  read it');
  });

  for (const [from, to] of [
    [80, 60],
    [120, 70],
    [200, 90],
  ] as const) {
    it(`keeps to a window that is made ${to} columns wide from ${from}`, async () => {
      const { ui } = await scanning(from, 30, { paced: true });
      const before = ui.frames.length;
      ui.resize(to, 30);
      // Ink draws its last picture on the new window at once. The app makes another a moment later.
      assert.ok(ui.frames.length > before, 'Ink did not hear of the new size');
      await settle(2 * PICTURE_MS);
      const drawn = ui.frames.slice(before).map((frame) => stripVTControlCharacters(frame));
      assert.ok(drawn.some((frame) => frame.includes('Hunting in')), drawn.join('\n'));
      for (const frame of drawn) assertFits(frame, to, 30);
    });
  }

  it('shows a stage as soon as the engine begins it', async () => {
    const services = new FakeServices();
    let report: (progress: ProgressParams) => void = () => undefined;
    let release: () => void = () => undefined;
    services.scanGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const scan = services.scan.bind(services);
    services.scan = (request) => {
      report = request.onProgress;
      return scan(request);
    };
    const controller = new AppController(services, { version: '0.1.0', features: EVERY_FEATURE });
    await controller.start();
    const done = controller.submit('/scan');
    await waitUntil(() => controller.getSnapshot().live.scan?.report.phase === 'parse', () => JSON.stringify(controller.getSnapshot().live));
    const now = (): string | undefined => controller.getSnapshot().live.scan?.report.phase;
    // Two reports of one stage in a moment make one picture; a stage that begins makes its own.
    report({ scan_id: 's-fake-1', phase: 'parse', done: 3, total: 4 });
    assert.equal(controller.getSnapshot().live.scan?.report.done, 1);
    for (const phase of ['bind', 'misuse', 'tier', 'write', 'done'] as const) {
      report({ scan_id: 's-fake-1', phase, done: 0, total: null });
      assert.equal(now(), phase);
    }
    release();
    await done;
    assert.equal(controller.getSnapshot().live.scan, undefined);
    assert.equal(controller.getSnapshot().live.activity, undefined);
  });

  it('takes the reports of the engine at the same pace while no scan is on screen', async () => {
    const services = new FakeServices();
    const controller = new AppController(services, { version: '0.1.0', features: EVERY_FEATURE });
    await controller.start();
    const said: Array<string | undefined> = [];
    services.compareHandover = async (_root, watch) => {
      for (const phase of ['parse', 'bind', 'misuse', 'tier'] as const) {
        watch.onProgress({ scan_id: 's-fake-1', phase, done: 0, total: null });
        said.push(controller.getSnapshot().live.activity);
      }
      throw new Error('there is nothing to compare');
    };
    await controller.compareHandover();
    assert.equal(said.length, 4);
    assert.match(said[0] ?? '', /^Reading the code/);
    assert.equal(new Set(said).size, 1, said.join('\n'));
    assert.equal(controller.getSnapshot().live.scan, undefined);
  });

  it('leaves the screen when the scan is stopped or fails', async () => {
    const stopped = await scanning(80, 24);
    await stopped.ui.type(KEYS.escape, 80);
    await stopped.until('Scan cancelled');
    assert.doesNotMatch(stopped.live(), /Hunting|░/);

    const failing = new FakeServices();
    failing.scan = async () => {
      throw new Error('the engine stopped');
    };
    const controller = new AppController(failing, { version: '0.1.0', features: EVERY_FEATURE });
    await controller.start();
    await controller.submit('/scan');
    assert.equal(controller.getSnapshot().live.scan, undefined);
  });
});
