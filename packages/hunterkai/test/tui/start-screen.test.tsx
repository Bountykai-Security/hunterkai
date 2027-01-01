/** The first screen: the logo, what HunterKai is, and the menu of what to do next. */

import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { App } from '../../src/tui/app.js';
import { AppController, type AppUpdates } from '../../src/tui/app-controller.js';
import { PICTURE_MS, STROKES } from '../../src/tui/logo.js';
import { nextStep, type MenuItem, type NextStepFacts } from '../../src/tui/next-step.js';
import { setColours } from '../../src/tui/theme.js';
import type { UpdateNews } from '../../src/update/news.js';
import { FakeServices, KEYS, NO_MODEL_FEATURES, scanReading, settle, waitUntil } from '../support/app-fakes.js';
import { atRest, renderForTest, stillClock, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];
afterEach(() => {
  for (const screen of opened.splice(0)) screen.unmount();
  setColours(true, 'every');
});

const THEN = new Date(2026, 10, 30, 15, 41);
const LONG = `/work/customers/${'a-folder-with-a-long-name/'.repeat(5)}project`;

/** Services of a folder that was scanned before. */
function scannedBefore(root = '/work/project'): FakeServices {
  const services = new FakeServices();
  services.cwd = root;
  services.repo = { ...services.repo, root };
  services.earlier = { scanId: 's-earlier', root, audit: false, trusted: false, earlier: { startedAt: THEN } };
  return services;
}

/** What npm said about newer versions before the app was opened. */
function knownNews(news: UpdateNews | undefined): AppUpdates {
  return { personKnows: true, news, personWasTold: () => undefined, ask: async () => undefined, close: async () => undefined };
}

async function startApp(services: FakeServices, columns = 80, rows = 24, { news, ...terminal }: { terminal?: boolean; readAloud?: boolean; news?: UpdateNews | undefined } = {}) {
  const controller = new AppController(services, { version: '0.1.0', features: NO_MODEL_FEATURES, exitWindowMs: 300, updates: async () => knownNews(news) });
  const ui = renderForTest(<App controller={controller} services={services} />, columns, rows, terminal);
  opened.push(ui);
  await controller.start();
  await settle();
  /** Everything on the screen, without frames and with one space between words. */
  const text = (): string => ui.frame().replace(/[│╭╮╰╯─]/g, ' ').replace(/\s+/g, ' ');
  const until = (words: string): Promise<void> => waitUntil(() => text().includes(words), () => ui.frame());
  return { ui, controller, services, text, until };
}

/** The strokes of the large claw mark in a frame. */
const strokes = (frame: string): number => /^ {5}(?:(██) {3}|.{5})(?:(██) {3}|.{5})(██|..)/m.exec(frame)?.slice(1).filter((mark) => mark === '██').length ?? 0;

/** Rows that went above a window of `rows` so far, and do not come back. The cursor waits on the row below the last one. */
const above = (ui: Rendered, rows: number): number => Math.max(0, ...ui.frames.map((frame) => frame.split('\n').length + 1 - rows));

/** The longest that is said about a newer version. */
const NEWS: UpdateNews = {
  available: 'HunterKai 0.1.1 is available, you have 0.1.0.',
  update: 'Update: npm install -g hunterkai@0.1.1',
  where: 'Type it in your home folder, not inside a repository you do not trust.',
  releases: 'Release notes: https://github.com/Bountykai-Security/hunterkai/releases',
};

/**
 * What can be special about a folder that was scanned before. `at60`: how many rows go above a window of
 * 60 by 24 then, where the first is the empty one above the logo. Two notes are too long for that window.
 */
const BEFORE: ReadonlyArray<{ readonly what: string; readonly root?: string; readonly change?: (services: FakeServices) => void; readonly news?: UpdateNews; readonly at60: 0 | 1 | 'too long' }> = [
  { what: 'nothing', at60: 0 },
  { what: 'a long folder name', root: '/home/someone/customers/a-rather-long-folder-name/services/the-long-name-of-a-project', at60: 1 },
  { what: 'a changed file', change: (services) => void (services.earlier = { ...services.earlier!, earlier: { startedAt: THEN, outdated: '1 file changed since the last scan (app/db.py)' } }), at60: 0 },
  { what: 'findings in tests', change: (services) => void (services.inTests = 12), at60: 1 },
  { what: 'settings of the folder', change: (services) => void (services.scanReading = scanReading({ code: 4, ignoredSettings: 1 })), at60: 'too long' },
  { what: 'a newer version', news: NEWS, at60: 'too long' },
];

describe('the first screen', () => {
  for (const [columns, rows, large] of [
    [60, 24, false],
    [80, 24, false],
    [80, 27, false],
    [77, 28, false],
    [78, 28, true],
    [120, 40, true],
    [200, 50, true],
  ] as const) {
    it(`says what HunterKai is, who makes it and where it works, at ${columns} by ${rows}`, async () => {
      for (const colours of [true, false]) {
        setColours(colours, '16');
        const { ui, text } = await startApp(new FakeServices(), columns, rows);
        const said = text();
        for (const words of [
          'The security hunter for your code.',
          'Engine-led security audit for Python and JavaScript/TypeScript.',
          'Never runs the code it scans · no telemetry · scans offline by default',
          'HunterKai 0.1.0 · by BountyKai',
          'Folder: /work/project',
          'Press Enter to scan this folder',
          '▌ Hunt',
          'Connect my agent',
          'Settings',
          'project · untrusted · mode offline · no scan yet',
        ]) {
          assert.ok(said.includes(words), `${words}\n${ui.frame()}`);
        }
        assert.equal(said.includes('Press Enter to scan this folder, or type / for commands'), columns > 60, 'the rest is said where it fits on the row');
        for (const begins of ['The security hunter', 'Folder: ', 'Type /help for commands']) assert.match(ui.frame(), new RegExp(`^ {2}${begins}`, 'm'), 'all of it begins in one column');
        assert.equal(said.includes('/// HunterKai'), !large, ui.frame());
        assert.equal(strokes(ui.frame()), large ? 3 : 0, ui.frame());
        for (const line of ui.frame().split('\n')) assert.ok([...line].length <= columns, line);
        assert.doesNotMatch(ui.frame(), /…/, 'nothing is cut');
        assert.equal(ui.frame().split('by BountyKai').length, 2, 'the publisher is named once');
      }
    });
  }

  for (const [columns, rows] of [
    [60, 24],
    [80, 24],
    [120, 24],
    [80, 28],
    [100, 30],
    [120, 30],
  ] as const) {
    it(`stays whole in a window of ${columns} by ${rows}, whatever is said below it and whatever a person looks at`, async () => {
      const opening = async (services: FakeServices, what: string, allowed: number, news?: UpdateNews): Promise<void> => {
        const { ui, until } = await startApp(services, columns, rows, { news });
        await until(services.earlier === undefined ? '▌ Hunt' : 'Last results');
        const whole = (when: string): void => assert.ok(above(ui, rows) <= allowed, `${what}, ${when}: ${above(ui, rows)} rows above the window\n${ui.frame()}`);
        whole('opened');
        for (let i = 0; i < 4; i += 1) await ui.type(KEYS.down);
        whole('every line of the menu chosen once');
        await ui.type('/');
        await until('/scan');
        for (let i = 0; i < 16; i += 1) await ui.type(KEYS.down, 20);
        whole('every command looked at');
        await ui.type(KEYS.backspace);
        await until('all commands');
        whole('the command deleted again');
      };
      await Promise.all([
        opening(new FakeServices(), 'a folder that was not scanned', 0),
        ...BEFORE.map(async ({ what, root, change, news, at60 }) => {
          const allowed = columns > 60 ? 0 : at60;
          if (allowed === 'too long') return;
          const services = scannedBefore(root);
          change?.(services);
          await opening(services, what, allowed, news);
        }),
      ]);
    });
  }

  it('gives its last empty row to the hint that a first Ctrl+C leaves', async () => {
    const services = scannedBefore();
    services.scanReading = scanReading({ code: 4, ignoredSettings: 1 });
    const { ui, until } = await startApp(services);
    await until('▌ Last results');
    await ui.type(KEYS.ctrlC);
    await until('Press Ctrl+C again to exit.');
    assert.equal(above(ui, 24), 0, ui.frame());
  });

  it('shows the whole of a long folder name', async () => {
    for (const [columns, rows] of [
      [60, 24],
      [80, 24],
      [120, 40],
    ] as const) {
      const { ui } = await startApp(scannedBefore(LONG), columns, rows);
      assert.ok(ui.frame().replace(/\s/g, '').includes(`Folder:${LONG}`), ui.frame());
      for (const line of ui.frame().split('\n')) assert.ok([...line].length <= columns, line);
    }
  });
});

/** What the menu says: each line as `label: words`, with a mark before the chosen one. */
const menuOf = (frame: string): string[] =>
  frame
    .slice(frame.lastIndexOf('╯') + 1)
    .split('\n')
    .flatMap((line) => {
      const [, mark, label, about] = /^ {2}(▌| ) (\S.*?) {4,}(\S.*)$/.exec(line) ?? [];
      return label === undefined || about === undefined ? [] : [`${mark === '▌' ? '> ' : ''}${label}: ${about.trim()}`];
    });

describe('the menu of the first screen', () => {
  it('offers what is possible now, with the likeliest chosen', async () => {
    const none = await startApp(new FakeServices());
    assert.deepEqual(menuOf(none.ui.frame()), [
      '> Hunt: scan this folder now, it changes nothing in it',
      'Connect my agent: Claude Code, Codex or Cursor can fix what is found',
      'Settings: trust in this folder, mode, agent',
    ]);
    const some = await startApp(scannedBefore());
    await some.until('Last results');
    assert.deepEqual(menuOf(some.ui.frame()), [
      'Hunt again: scan this folder again',
      '> Last results: read the 4 findings',
      'Fix with my agent: give the first 3 to your coding agent',
      'Settings: trust in this folder, mode, agent',
    ]);
    const unread = scannedBefore();
    unread.findingList = [];
    unread.scanReading = scanReading({ code: 0 });
    const nothing = await startApp(unread);
    await nothing.until('Last results');
    assert.deepEqual(menuOf(nothing.ui.frame()).slice(0, 2), ['> Hunt again: scan this folder again', 'Last results: nothing was checked: see why']);
  });

  it('is walked with the arrow keys, and Enter does what the box says', async () => {
    for (const [columns, rows] of [
      [60, 24],
      [80, 24],
      [120, 40],
    ] as const) {
      const { ui, until, services } = await startApp(scannedBefore(), columns, rows);
      await until('Press Enter to read the 4 findings');
      await ui.type(KEYS.down);
      await until('Press Enter to give the first 3 to your coding agent');
      await ui.type(KEYS.down);
      await until('Press Enter to open the settings');
      await ui.type(KEYS.down);
      await until('Press Enter to scan this folder again');
      await ui.type(KEYS.up);
      await until('Press Enter to open the settings');
      await ui.type(KEYS.enter);
      await until('Welcome to HunterKai');
      await ui.type(KEYS.escape, 60);
      await until('Setup closed; nothing was changed.');
      // The menu is still one, and begins at the likeliest again.
      await until('Press Enter to read the 4 findings');
      await ui.type(KEYS.down);
      await ui.type(KEYS.enter);
      await until('to your coding agent');
      await until('Esc');
      await ui.type(KEYS.escape, 60);
      await until('read it');
      await ui.type(KEYS.escape, 60);
      await until('Press Enter to read the 4 findings');
      await ui.type(KEYS.up);
      await ui.type(KEYS.enter);
      await waitUntil(() => services.calls.some((call) => call.startsWith('scan ')), () => ui.frame());
    }
  });

  it('stays where it is when another line is chosen', async () => {
    for (const columns of [60, 80, 100]) {
      const { ui, until } = await startApp(scannedBefore(), columns);
      await until('▌ Last results');
      const places: number[] = [];
      for (let i = 0; i < 5; i += 1) {
        const lines = ui.frame().split('\n');
        places.push(lines.findIndex((line) => line.includes('Hunt again')));
        assert.equal(lines.findIndex((line) => line.startsWith('╰')) - lines.findIndex((line) => line.startsWith('╭')), 2, `the box has one row:\n${ui.frame()}`);
        await ui.type(KEYS.down);
      }
      assert.deepEqual(places, places.map(() => places[0]), ui.frame());
    }
  });

  it('leads straight to the agents when nothing was found yet', async () => {
    const { ui, until, services, text } = await startApp(new FakeServices());
    await until('Press Enter to scan this folder');
    await ui.type(KEYS.down);
    await until('Press Enter to connect your coding agent');
    await ui.type(KEYS.enter);
    await until('Which agent?');
    assert.doesNotMatch(text(), /Welcome to HunterKai/);
    await ui.type('1');
    await until('Run this now?');
    await ui.type('n');
    await until('Not registered');
    await ui.type(KEYS.enter);
    await until('Mode: inside your agent');
    await ui.type('2');
    await until('Setup saved');
    assert.equal(services.saved.at(-1)?.agentHost, 'claude-code');
    assert.equal(services.saved.at(-1)?.trustFolder, undefined, 'what was not asked stays as it is');
    // It is chosen now. Whether the registration worked is not known, and not said.
    await until('Change my agent now: Claude Code');
    assert.doesNotMatch(menuOf(ui.frame()).join('\n'), /Connect my agent|registered/);
    // The settings begin at their beginning.
    await ui.type(KEYS.up);
    await until('Press Enter to open the settings');
    await ui.type(KEYS.enter);
    await until('Welcome to HunterKai');
  });

  it('names the agent that was chosen before, as long as HunterKai works with one', async () => {
    for (const [mode, agent_host, line] of [
      ['agent', 'claude-code', 'Change my agent: now: Claude Code'],
      ['agent', 'cursor', 'Change my agent: now: Cursor'],
      ['agent', undefined, 'Connect my agent: Claude Code, Codex or Cursor can fix what is found'],
      ['offline', 'codex', 'Connect my agent: Claude Code, Codex or Cursor can fix what is found'],
    ] as const) {
      const services = new FakeServices();
      services.settings = { ...services.settings, mode, ...(agent_host === undefined ? {} : { agent_host }) };
      const { ui, until, controller } = await startApp(services);
      await until('▌ Hunt');
      assert.equal(menuOf(ui.frame())[1], line);
      if (mode !== 'agent' || agent_host === undefined) continue;
      await ui.type(KEYS.down);
      await until('Press Enter to change your coding agent');
      await ui.type(KEYS.enter);
      await until('Which agent?');
      await ui.type(KEYS.escape, 60);
      await until('Setup closed; nothing was changed.');
      await ui.submit('/mode offline');
      await until('Mode: offline.');
      assert.equal(controller.getSnapshot().next.menu?.find(({ id }) => id === 'agent')?.label, 'Connect my agent');
    }
  });

  it('goes back to the first screen from the agents with Esc', async () => {
    const { ui, until, services } = await startApp(new FakeServices());
    await ui.type(KEYS.down);
    await ui.type(KEYS.enter);
    await until('Which agent?');
    await ui.type(KEYS.escape, 60);
    await until('Press Enter to scan this folder');
    assert.deepEqual(services.saved, []);
  });

  it('gives way to what is typed, and to the history from the first line on', async () => {
    const { ui, until, text } = await startApp(scannedBefore());
    await until('▌ Last results');
    await ui.type(KEYS.down);
    await ui.type('/he');
    await until('/help');
    assert.match(ui.frame(), /> \/he/);
    assert.doesNotMatch(text(), /Fix with my agent/);
    await ui.type(KEYS.ctrlC);
    await until('Press Enter to give the first 3 to your coding agent');
    await ui.type('/');
    await until('▌ /scan');
    await ui.type(KEYS.down);
    assert.doesNotMatch(ui.frame(), /▌ \/scan/, 'the arrows walk the commands while they are open');
    await ui.type(KEYS.escape, 60);
    await ui.type(KEYS.escape, 60);
    await ui.submit('/history');
    await until('Enter read the 4 findings');
    assert.match(text(), /\/handover give the first 3 to your coding agent \/scan scan this folder again/);
    await ui.type(KEYS.up);
    assert.match(ui.frame(), /> \/history/, 'the arrows walk the history');
  });

  it('puts the start of the command into the box where only a path is missing', async () => {
    const services = new FakeServices();
    services.repo = { root: '/home/user', trusted: false, canTrust: false, holdsRecords: true };
    const { ui, until } = await startApp(services);
    assert.deepEqual(menuOf(ui.frame())[0], '> Hunt: scan the folder of a project: type its path');
    await ui.type(KEYS.enter);
    await until('> /scan');
    await ui.type('../shop');
    await ui.type(KEYS.enter);
    await waitUntil(() => services.calls.includes('scan ../shop audit=false'), () => ui.frame());
  });

  it('says nothing about what to do while the last scan is looked for', async () => {
    const services = scannedBefore();
    let answer = (): void => undefined;
    const asked = new Promise<void>((resolve) => (answer = resolve));
    const { earlier } = services;
    services.earlierScan = async () => {
      await asked;
      return earlier;
    };
    const { ui, until, text } = await startApp(services);
    assert.match(text(), /looking for the last scan/);
    assert.deepEqual(menuOf(ui.frame()), []);
    await ui.type(KEYS.down);
    await ui.type(KEYS.enter);
    assert.ok(!services.calls.some((call) => call.startsWith('scan ') || call.startsWith('findings ')));
    answer();
    await until('▌ Last results');
  });

  it('has one line that does what Enter does, whatever is known', () => {
    const again = { command: '/scan', does: 'scan this folder again' };
    const facts: NextStepFacts = { scan: 'none', findings: 0, nothingChecked: false, outdated: false, agentIsWorking: false, again };
    const giving = 'give them to your coding agent';
    const labels = (menu: readonly MenuItem[] | undefined): string[] | undefined => menu?.map(({ label }) => label);
    for (const [change, expected] of [
      [{}, ['Hunt', 'Connect my agent', 'Settings']],
      [{ scan: 'stopped' }, ['Hunt again', 'Connect my agent', 'Settings']],
      [{ scan: 'done' }, ['Hunt again', 'Last results', 'Connect my agent', 'Settings']],
      [{ scan: 'done', findings: 1, giving }, ['Hunt again', 'Last results', 'Fix with my agent', 'Settings']],
      [{ scan: 'done', findings: 9, giving, outdated: true }, ['Hunt again', 'Last results', 'Fix with my agent', 'Settings']],
      [{ scan: 'done', findings: 2 }, ['Hunt again', 'Last results', 'Connect my agent', 'Settings']],
      [{ agent: 'Codex' }, ['Hunt', 'Change my agent', 'Settings']],
      [{ agent: 'Codex', scan: 'done', findings: 1, giving }, ['Hunt again', 'Last results', 'Fix with my agent', 'Settings']],
    ] as const) {
      const { enter, menu } = nextStep({ ...facts, ...change });
      assert.deepEqual(labels(menu), expected);
      assert.equal(menu?.filter(({ command }) => command === enter.command).length, 1, enter.command);
      assert.equal(new Set(menu?.map(({ id }) => id)).size, menu?.length);
    }
    assert.equal(nextStep({ ...facts, scan: 'done', agentIsWorking: true }).menu, undefined, 'the next step is up to the agent');
  });
});

describe('the claw mark', () => {
  for (const [columns, rows] of [
    [80, 28],
    [100, 30],
  ] as const) {
    it(`is drawn stroke by stroke in under half a second, once, where something may move: ${columns} by ${rows}`, async (t) => {
      const clock = stillClock(t);
      const { ui } = await startApp(new FakeServices(), columns, rows, { terminal: true });
      for (let drawn = 0; drawn <= STROKES; drawn++) {
        if (drawn > 0) clock.passed += PICTURE_MS;
        await waitUntil(() => ui.frame().includes('by BountyKai') && strokes(ui.frame()) === drawn, () => ui.frame());
      }
      assert.ok(clock.passed < 500, 'under half a second');
      await atRest(ui, clock);
      const seen = ui.frames.filter((frame) => frame.includes('by BountyKai')).map(strokes);
      assert.deepEqual([...new Set(seen)], [0, 1, 2, 3], seen.join(' '));
      assert.deepEqual(seen, [...seen].sort(), 'no stroke goes away again');
      assert.match(ui.frames.find((frame) => frame.includes('by BountyKai')) ?? '', /for commands/, 'the box takes keys as soon as the logo is there');
      assert.equal(ui.frame().split('by BountyKai').length, 2, 'it stands there once');
    });
  }

  it('is there at once without a terminal, for a screen reader, and in a small window', async () => {
    const still = await startApp(new FakeServices(), 80, 28);
    assert.deepEqual([...new Set(still.ui.frames.filter((frame) => frame.includes('by BountyKai')).map(strokes))], [3]);
    const small = await startApp(new FakeServices(), 80, 16, { terminal: true });
    assert.ok(small.ui.frames.filter((frame) => frame.includes('by BountyKai')).every((frame) => frame.includes('/// HunterKai')));
    const spoken = await startApp(new FakeServices(), 80, 28, { terminal: true, readAloud: true });
    await settle();
    const said = spoken.ui.frames.join('\n');
    assert.match(said, /HunterKai\n/);
    assert.doesNotMatch(said, /█/, 'blocks are nothing to read aloud');
  });

  it('is whole at once when a person goes on', async (t) => {
    stillClock(t);
    for (const keys of ['/', KEYS.enter]) {
      const { ui, text } = await startApp(new FakeServices(), 80, 28, { terminal: true });
      await waitUntil(() => text().includes('by BountyKai'), () => ui.frame());
      assert.equal(strokes(ui.frame()), 0, 'nothing is drawn yet');
      await ui.type(keys);
      await waitUntil(() => strokes(ui.frame()) === 3, () => ui.frame());
      await settle(400);
      assert.equal(text().split('by BountyKai').length, 2, ui.frame());
    }
  });
});
