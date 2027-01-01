/** Scanning a folder again: the results of the last scan are there when the app opens, and a new scan says what changed. */

import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { AppController } from '../../src/tui/app-controller.js';
import { App } from '../../src/tui/app.js';
import type { EarlierScan } from '../../src/tui/services.js';
import { FakeServices, KEYS, NO_MODEL_FEATURES, openScreen, scanReading, settle, waitUntil } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];
afterEach(() => {
  for (const screen of opened.splice(0)) screen.unmount();
});

const THEN = new Date(2026, 10, 30, 15, 41);

function scannedBefore(earlier: EarlierScan = { startedAt: THEN }): FakeServices {
  const services = new FakeServices();
  services.earlier = { scanId: 's-earlier', root: services.repo.root, audit: false, trusted: false, earlier };
  return services;
}

/** Services that give every scan an id of its own. */
function everyScanNew(): FakeServices {
  const services = new FakeServices();
  const scan = services.scan.bind(services);
  let made = 0;
  services.scan = async (request) => ({ ...(await scan(request)), scanId: `s-${(made += 1)}` });
  return services;
}

async function startApp(services: FakeServices, columns = 100, rows = 40) {
  const controller = new AppController(services, { version: '0.1.0', features: NO_MODEL_FEATURES, exitWindowMs: 300 });
  const ui = renderForTest(<App controller={controller} services={services} />, columns, rows);
  opened.push(ui);
  await controller.start();
  await settle();
  const screen = (): string => openScreen(ui.frame()).replace(/\s*│\n?\s*│?\s*/g, ' ').replace(/\s+/g, ' ');
  const until = (text: string): Promise<void> => waitUntil(() => screen().includes(text), () => ui.frame());
  const said = (): string => controller.getSnapshot().entries.map((entry) => ('text' in entry ? entry.text : '')).join('\n');
  return { ui, controller, services, until, screen, said };
}

for (const [columns, rows] of [
  [80, 24],
  [120, 40],
] as const) {
  describe(`opening the app again at ${columns} by ${rows}`, () => {
    it('says what the last scan listed and when, and Enter opens it', async () => {
      const { ui, services, until, screen, said } = await startApp(scannedBefore(), columns, rows);
      await until('Press Enter to read the 4 findings');
      assert.match(said(), /The last scan of this folder, on 30 November at 15:41: 4 findings, 3 to read first: 2 critical, 1 medium\./);
      // The line above the box always says when. The bar says it where there is room beside the rest.
      assert.match(screen(), columns === 80 ? /project · untrusted · mode offline · 4 findings$/ : /project · untrusted · mode offline · 4 findings \(30 November at 15:41\)$/);
      assert.match(screen(), /Hunt again scan this folder again ▌ Last results read the 4 findings Fix with my agent give the first 3 to your coding agent/);
      await ui.type(KEYS.enter);
      await until('Enter read it');
      assert.match(screen(), /Note: This scan is of 30 November at 15:41\./);
      assert.match(screen(), /SQL injection: request data reaches a query/);
      assert.ok(!services.calls.some((call) => call.startsWith('scan ')), 'nothing was scanned');
      for (const line of ui.frame().split('\n')) assert.ok([...line].length <= columns, line);

      await ui.type('s');
      await until('scan again');
      await settle();
      assert.ok(services.calls.includes('scan /work/project audit=false'));
      assert.doesNotMatch(screen(), /This scan is of/, 'the scan is a new one');
    });
  });
}

for (const [columns, rows] of [
  [80, 24],
  [120, 40],
] as const) {
  describe(`scanning again at ${columns} by ${rows}`, () => {
    /** Services that give every scan an id of its own. */
    it('says what became of the findings, and c shows each of them', async () => {
      const services = everyScanNew();
      const { ui, until, screen } = await startApp(services, columns, rows);
      await ui.submit('');
      await until('Enter read it');
      assert.doesNotMatch(screen(), /Compared with|what changed/, 'there is nothing to compare with');
      services.findingList = services.findingList.filter((f) => f.id !== 'HK-0002');
      await ui.type('s');
      await until('Note: Compared with the scan before: of 4 findings, 1 is no longer found and 3 are still found.');
      assert.match(screen(), /c what changed/);
      await ui.type(KEYS.down);
      await ui.type('c');
      await until('No longer found (1)');
      assert.match(screen(), /Still found \(3\).* No longer found \(1\) CRITICAL SQL injection: request data reaches a query app\/db\.py:31/);
      assert.match(screen(), /a give the 2 to read first to your coding agent s scan again .*Esc back to the list/);
      assert.ok(openScreen(ui.frame()).split('\n').length < rows, ui.frame());
      await ui.type(KEYS.escape, 60);
      await until('2 of 3');
      assert.match(screen(), /▌ MEDIUM +Weak hash/, 'the list is where it was left');
    });

    it('names the ones HunterKai is less sure of as well, gone and new', async () => {
      const services = everyScanNew();
      const all = services.findingList;
      const { ui, until, screen } = await startApp(services, columns, rows);
      await ui.submit('');
      await until('Enter read it');
      services.findingList = all.filter((f) => f.tier !== 'plausible');
      await ui.type('s');
      await until('Note: Compared with the scan before: of 4 findings, 1 is no longer found and 3 are still found.');
      await ui.type('c');
      await until('No longer found (1)');
      assert.match(screen(), /No longer found \(1\) HIGH Server-side request forgery src\/fetch\.js:22 (?:· )?less sure "No longer found" means/);
      assert.match(screen(), /a give what is left to your coding agent/);
      services.findingList = all;
      await ui.type('s');
      await until('Note: Compared with the scan before: all 3 findings are still found. 1 finding is new.');
      await ui.type('c');
      await until('New (1): the earlier scan did not report it');
      assert.match(screen(), /New \(1\): the earlier scan did not report it HIGH Server-side request forgery src\/fetch\.js:22 (?:· )?less sure (?:· )?HK-0004/);
    });

    it('compares the ones HunterKai is less sure of when there were no others', async () => {
      const services = everyScanNew();
      services.findingList = services.findingList.slice(0, 2).map((f) => ({ ...f, disposition: 'open' as const, tier: 'plausible' as const, blocking_cause: 'unknown-callee' as const }));
      const { ui, until } = await startApp(services, columns, rows);
      await ui.submit('');
      await until('none to read first: HunterKai is less sure of them.');
      services.findingList = services.findingList.slice(0, 1);
      await ui.type('s');
      await until('Note: Compared with the scan before: of 2 findings, 1 is no longer found and 1 is still found.');
    });

    it('says so when the last finding is gone, and still not that the code is secure', async () => {
      const services = everyScanNew();
      services.findingList = services.findingList.filter((f) => f.id === 'HK-0002');
      const { ui, until, screen } = await startApp(services, columns, rows);
      await ui.submit('');
      await until('Enter read it');
      services.findingList = [];
      await ui.type('s');
      await until('This scan has no findings.');
      assert.match(screen(), /That does not mean the code is secure\./);
      assert.match(screen(), /Note: Compared with the scan before: the finding is no longer found\./);
      await ui.type('c');
      await until('It does not prove that the weakness is gone: read the change.');
      assert.doesNotMatch(screen(), /give what is left/);
      await ui.type(KEYS.escape, 60);
      await until('This scan has no findings.');
      await ui.type(KEYS.ctrlC);
      assert.match(ui.frame(), /Ctrl\+C again to exit/);
      assert.match(screen(), /This scan has no findings\./, 'Ctrl+C is not the key c');
    });
  });
}

/** What the engine knows about a scan and its counts do not say. */
const NOTICE = 'Request data entering through Koa is not followed, so flows from those requests are not checked.';

/** Services whose first finding is of a rule that is held for review. */
function withHeldRule(services: FakeServices): FakeServices {
  const [weak, ...others] = services.findingList;
  services.findingList = [...(weak === undefined ? [] : [{ ...weak, disposition: 'open' as const, tier: 'plausible' as const, blocking_cause: 'held-rule' as const }]), ...others];
  return services;
}

/** Services with a finding of a held rule, two more in test code, and a decision that lapsed. */
function withWarnings(services: FakeServices): FakeServices {
  withHeldRule(services);
  services.inTests = 2;
  services.scanReading = scanReading({ notices: [NOTICE], lapsed: 1, ignoredSettings: 1 });
  return services;
}

const WARNINGS = [
  NOTICE,
  'This folder brings its own settings for HunterKai, for example findings that somebody dismissed. They were ignored, because you have not said that you trust it: /setup asks.',
  '1 earlier decision to close a finding does not count any more, because the code or the finding changed: it is open again (/dismiss list, /baseline show).',
  '2 more findings in test or example code are not listed (hunterkai scan --include-tests lists them).',
];

for (const [columns, rows] of [
  [80, 24],
  [120, 40],
] as const) {
  describe(`the warnings of an earlier scan at ${columns} by ${rows}`, () => {
    it('are not lost at the next start, and stand where the list says they are', async () => {
      const { ui, until, screen, said } = await startApp(withWarnings(scannedBefore()), columns, rows);
      await until('Press Enter to read the 4 findings');
      assert.deepEqual(said().split('\n').filter((line) => line.startsWith('Note: ')), WARNINGS.map((line) => `Note: ${line}`));
      await ui.type(KEYS.enter);
      await until('Enter read it');
      const shown = WARNINGS.filter((line) => screen().includes(`Note: ${line}`));
      if (rows < 40) assert.match(screen(), /there are \d+ remarks about this scan above the list; Esc closes it\./);
      assert.ok(shown.length === WARNINGS.length || /above the list; Esc closes it/.test(screen()), ui.frame());
      await ui.type(KEYS.escape, 60);
      await ui.submit('/coverage');
      await until('Press Enter to read the 4 findings');
      assert.equal(said().split(NOTICE).length - 1, 2, '/coverage names it as well');
    });

    it('leave a finding of a held rule to its page, and name it only for a list without all findings', async () => {
      const engine = 'Held for review: 1 finding of a rule (1 py.sql). `hunterkai scan --show plausible` lists it.';
      for (const [cut, earlier, sentence] of [
        [false, true, undefined],
        [false, false, undefined],
        [true, true, 'Held for review: at least 1 finding of a rule that still raises more false alarms than real findings of this kind on ordinary code.'],
        [true, false, engine],
      ] as const) {
        const services = withHeldRule(earlier ? scannedBefore() : new FakeServices());
        services.scanReading = scanReading({});
        const scan = services.scan.bind(services);
        services.scan = async (request) => {
          const made = await scan(request);
          return { ...made, ...(made.summary === undefined ? {} : { summary: { ...made.summary, notices: [engine] } }) };
        };
        const findings = services.findings.bind(services);
        services.findings = async (...asked) => {
          const list = await findings(...asked);
          return cut ? { ...list, total: list.total + 1 } : list;
        };
        const { ui, until, said, screen, controller } = await startApp(services, columns, rows);
        if (earlier) {
          await until('Press Enter to read the');
          await ui.type(KEYS.enter);
        } else await ui.submit('/scan');
        await until('Enter read it');
        const remarks = JSON.stringify([said(), controller.getSnapshot().entries]);
        if (sentence !== undefined) assert.ok(remarks.includes(sentence), remarks);
        else {
          assert.doesNotMatch(`${remarks} ${screen()}`, /Held for review|remarks? about this scan/);
          await ui.type('G');
          await ui.type(KEYS.enter);
          await until('HunterKai is less sure of this one: this rule still raises more false alarms than real findings of this kind on ordinary code.');
        }
      }
    });

    it('are said of a scan that a hand-over made too', async () => {
      const services = everyScanNew();
      services.scanReading = scanReading({ ignoredSettings: 1 });
      const { ui, until, said } = await startApp(services, columns, rows);
      await ui.submit('/handover check');
      await until('Enter read what is left');
      assert.match(said(), /\nNote: This folder brings its own settings for HunterKai, .* They were ignored, because you have not said that you trust it: \/setup asks\.\n/);
    });

    it('do not send a person who trusts the folder to say that they trust it', async () => {
      const services = scannedBefore({ startedAt: THEN, outdated: 'the last scan did not use the settings of this folder, which you trust' });
      services.repo = { ...services.repo, trusted: true };
      services.scanReading = scanReading({ ignoredSettings: 1 });
      const { ui, until, said, screen } = await startApp(services, columns, rows);
      await until('Press Enter to scan this folder again');
      assert.match(said(), /Note: This folder brings its own settings for HunterKai, for example findings that somebody dismissed\. This scan ignored them\. You trust the folder, so the next scan uses them\./);
      await ui.submit('/findings');
      await until('Enter read it');
      assert.doesNotMatch(`${said()} ${screen()}`, /you have not said that you trust/);
    });
  });
}

describe('scanning again', () => {
  it('compares only two whole scans of the same folder, and does without when it cannot', async () => {
    const services = new FakeServices();
    const scan = services.scan.bind(services);
    let made = 0;
    services.scan = async (request) => ({ ...(await scan(request)), scanId: `s-${(made += 1)}`, root: request.path === 'other' ? '/work/other' : '/work/project' });
    const compared = (): string[] => services.calls.filter((c) => c.startsWith('compareScans'));
    const { ui, until } = await startApp(services);
    const scanOnce = async (line: string): Promise<void> => {
      const before = made;
      await ui.submit(line);
      await waitUntil(() => made === before + 1, () => ui.frame());
      await until('Enter read it');
      await ui.type(KEYS.escape, 60);
    };
    await scanOnce('/scan');
    await scanOnce('/scan other');
    assert.deepEqual(compared(), [], 'another folder');
    await scanOnce('/scan --diff main');
    await scanOnce('/scan');
    assert.deepEqual(compared(), [], 'a scan of a change lists only a part');
    await scanOnce('/scan');
    assert.deepEqual(compared(), ['compareScans /work/project s-4 s-5']);
    services.compareScans = async () => {
      throw new Error('there is no such scan any more');
    };
    await scanOnce('/scan');
    assert.doesNotMatch(ui.frame(), /no such scan/);
  });

  it('compares with the last scan that read code, not with one that read nothing', async () => {
    const services = everyScanNew();
    const before = { findingList: services.findingList, scanReading: services.scanReading };
    const { ui, until, screen } = await startApp(services);
    await ui.submit('/scan');
    await until('Enter read it');
    services.findingList = [];
    services.scanReading = scanReading({ unread: [{ path: 'app/main.py', why: 'not read: the analysis of it did not finish' }], failed: 1 });
    await ui.type('s');
    await until('Nothing was checked.');
    Object.assign(services, before);
    await ui.type('s');
    await until('Enter read it');
    assert.match(screen(), /Note: Compared with the last scan that could read the code: all 4 findings are still found\./);
    assert.doesNotMatch(screen(), /new/);
    await ui.type('s');
    await until('Compared with the scan before: all 4 findings are still found.');
  });

  it('says that rules can differ when another version made the scan before', async () => {
    const services = everyScanNew();
    const compare = services.compareScans.bind(services);
    services.compareScans = async (...scans) => ({ ...(await compare(...scans)), otherVersion: '0.0.9' });
    const { ui, until } = await startApp(services);
    await ui.submit('/scan');
    await until('Enter read it');
    await ui.type('s');
    await until('c what changed');
    await ui.type('c');
    await until('HunterKai 0.0.9 made the earlier scan and this is 0.1.0. Their rules can differ, so a finding can come or go for that reason alone.');
  });

  it('names the scan of an earlier day', async () => {
    const services = scannedBefore({ startedAt: THEN, outdated: '1 file changed since the last scan (app/db.py)' });
    const { ui, until } = await startApp(services);
    await until('Press Enter to scan this folder again');
    services.findingList = services.findingList.filter((f) => f.id !== 'HK-0001');
    await ui.submit('');
    await until('Note: Compared with the scan of 30 November at 15:41: of 4 findings, 1 is no longer found and 3 are still found.');
  });
});

describe('opening the app again', () => {
  it('leads to a new scan when the code was changed since', async () => {
    const { ui, services, until, said } = await startApp(scannedBefore({ startedAt: THEN, outdated: '2 files changed since the last scan (app/db.py, app/jobs.py)' }));
    await until('Press Enter to scan this folder again');
    assert.match(said(), /4 findings, 3 to read first: 2 critical, 1 medium\.\n2 files changed since the last scan \(app\/db\.py, app\/jobs\.py\)\.$/);
    await ui.submit('/findings');
    await until('This scan is of 30 November at 15:41. 2 files changed since the last scan (app/db.py, app/jobs.py).');
    await ui.type(KEYS.escape, 60);
    await ui.submit('');
    await until('Enter read it');
    assert.ok(services.calls.includes('scan . audit=false'));
  });

  it('never lets a scan without findings look like a clean bill', async () => {
    const services = scannedBefore({});
    services.findingList = [];
    const clean = await startApp(services);
    await clean.until('Press Enter to scan this folder again');
    assert.match(clean.said(), /The last scan of this folder: no findings\. That does not mean the code is secure\./);
    assert.match(clean.screen(), /mode offline · 0 findings$/);

    const empty = scannedBefore();
    empty.findingList = [];
    empty.scanReading = scanReading({ code: 0 });
    const nothing = await startApp(empty);
    await nothing.until('Press Enter to scan this folder again');
    assert.match(nothing.said(), /The last scan of this folder, on 30 November at 15:41: Nothing was checked: there is no Python, JavaScript or TypeScript code in this folder\./);
    assert.match(nothing.screen(), /nothing checked \(30 November at 15:41\)/);
  });

  it('says nothing when there is no earlier scan, or when it cannot be read', async () => {
    const none = await startApp(new FakeServices());
    assert.ok(none.services.calls.includes('earlierScan /work/project'));
    assert.doesNotMatch(none.said(), /last scan/);
    assert.match(none.screen(), /Press Enter to scan this folder/);

    const services = new FakeServices();
    services.earlierScan = async () => {
      throw new Error('there is no engine');
    };
    const failed = await startApp(services);
    assert.doesNotMatch(failed.said(), /last scan|no engine/);
    assert.match(failed.screen(), /Press Enter to scan this folder/);
  });

  it('also brings them back when the first question is answered with "not now"', async () => {
    for (const answer of ['2', KEYS.escape]) {
      const services = scannedBefore();
      services.settings = { ...services.settings, setup_revision: 0 };
      const { ui, until, said } = await startApp(services);
      await until('Scan this folder now?');
      const boxes = ui.frames.filter((frame) => frame.includes('for commands') || frame.includes('looking for'));
      assert.deepEqual(boxes, [], 'no other screen shows before the question');
      assert.ok(!services.calls.some((call) => call.startsWith('earlierScan')), 'the question comes first');
      await ui.type(answer, 60);
      await until('Press Enter to read the 4 findings');
      assert.match(said(), /The last scan of this folder, on 30 November at 15:41: 4 findings/);
    }
  });

  it('does not say that there are no results while it still looks for them', async () => {
    const services = scannedBefore();
    let answer = (): void => undefined;
    const asked = new Promise<void>((resolve) => (answer = resolve));
    const { earlier } = services;
    services.earlierScan = async () => {
      await asked;
      return earlier;
    };
    const { ui, until, screen, said } = await startApp(services);
    assert.match(screen(), /looking for the last scan/);
    for (const command of ['/findings', '/coverage', '/handover']) await ui.submit(command);
    await settle();
    assert.equal(said().split('HunterKai is still looking for the last scan of this folder. Try again in a moment.').length - 1, 3, said());
    assert.doesNotMatch(said(), /no results yet|press Enter/);
    answer();
    await until('Press Enter to read the 4 findings');
    await ui.submit('/findings');
    await until('Enter read it');

    const none = await startApp(new FakeServices());
    await none.until('Press Enter to scan this folder');
    await none.ui.submit('/findings');
    await settle();
    assert.match(none.said(), /There are no results yet: press Enter, or type \/scan, to scan this folder\./);
  });

  it('gives way to what the person does meanwhile', async () => {
    const services = scannedBefore();
    let answer = (): void => undefined;
    const asked = new Promise<void>((resolve) => (answer = resolve));
    const { earlier } = services;
    services.earlierScan = async () => {
      await asked;
      return earlier;
    };
    const { ui, until, screen, said } = await startApp(services);
    assert.match(screen(), /> Type \/ for commands .*mode offline · looking for the last scan$/, 'whether there are results is not known yet');
    assert.doesNotMatch(screen(), /Press Enter|no scan yet/);
    await ui.submit('');
    assert.ok(!services.calls.some((call) => call.startsWith('scan ')), 'Enter does nothing that the screen does not say');
    await ui.submit('/scan');
    await until('Enter read it');
    answer();
    await settle();
    assert.doesNotMatch(said(), /The last scan of this folder/);
    assert.doesNotMatch(screen(), /This scan is of/);
    assert.ok(services.calls.includes('findings s-fake-1') && !services.calls.includes('findings s-earlier'));
  });
});
