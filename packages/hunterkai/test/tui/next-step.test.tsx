/** What Enter does on the main screen after a scan: it has to be what the screen says, in the folder it says. */

import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { UsageError } from '../../src/errors.js';
import { AppController } from '../../src/tui/app-controller.js';
import { App } from '../../src/tui/app.js';
import { HOLDS_RECORDS } from '../../src/tui/scan-words.js';
import { FakeServices, KEYS, NO_MODEL_FEATURES, allOutput, openScreen, settle, waitUntil } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];
afterEach(() => {
  for (const screen of opened.splice(0)) screen.unmount();
});

/** Services for two folders: the one the app was opened in, and one beside it. */
function twoFolders(findings = new FakeServices().findingList): FakeServices {
  const services = new FakeServices();
  services.findingList = findings;
  const scan = services.scan.bind(services);
  let made = 0;
  services.scan = async (request) => ({ ...(await scan(request)), scanId: `s-${(made += 1)}`, root: request.path.includes('my shop') ? '/work/my shop' : '/work/project' });
  return services;
}

async function startApp(services: FakeServices, columns = 80, rows = 24) {
  const controller = new AppController(services, { version: '0.1.0', features: NO_MODEL_FEATURES, exitWindowMs: 300 });
  const ui = renderForTest(<App controller={controller} services={services} />, columns, rows);
  opened.push(ui);
  await controller.start();
  await settle();
  const screen = (): string => openScreen(ui.frame()).replace(/\s*│\n?\s*│?\s*/g, ' ').replace(/\s+/g, ' ');
  const until = (text: string): Promise<void> => waitUntil(() => screen().includes(text), () => ui.frame());
  const scans = (): string[] => services.calls.filter((call) => call.startsWith('scan '));
  return { ui, controller, services, until, screen, scans };
}

for (const [columns, rows] of [
  [80, 24],
  [120, 40],
] as const) {
  describe(`scanning again with Enter at ${columns} by ${rows}`, () => {
    it('is of the same folder and in the same way as the last scan', async () => {
      const services = twoFolders([]);
      const { ui, until, screen, scans } = await startApp(services, columns, rows);
      for (const [typed, offered, asked] of [
        ['/scan "../my shop"', 'scan my shop again', 'scan ../my shop audit=false'],
        ['/audit', 'scan this folder again', 'scan . audit=true'],
        ['/audit ../my shop --diff main', 'scan my shop again', 'scan ../my shop audit=true diff=main'],
        ['/scan', 'scan this folder again', 'scan . audit=false'],
      ] as const) {
        await ui.submit(typed);
        await until('This scan has no findings.');
        await ui.type(KEYS.escape, 60);
        await until(`Press Enter to ${offered}, or type / for commands`);
        assert.match(screen(), new RegExp(`Enter ${offered} `));
        const before = scans().length;
        assert.equal(scans().at(-1), asked);
        await ui.type(KEYS.enter);
        await until('This scan has no findings.');
        assert.deepEqual(scans().slice(before), [asked]);
        await ui.type(KEYS.escape, 60);
      }
    });

    it('stands beside the findings as the command that does it', async () => {
      const { ui, until, screen, scans } = await startApp(twoFolders(), columns, rows);
      await ui.submit('/audit "../my shop"');
      await until('Enter read it');
      await ui.type(KEYS.escape, 60);
      await until('Press Enter to read the 4 findings');
      assert.match(screen(), /\/audit "\.\.\/my shop" scan my shop again/);
      await ui.submit('/audit "../my shop"');
      await until('Enter read it');
      assert.deepEqual(scans(), ['scan ../my shop audit=true', 'scan ../my shop audit=true']);
    });
  });
}

describe('the first scan', () => {
  it('can be made again after it was stopped, also in another folder', async () => {
    const services = twoFolders([]);
    services.scanGate = new Promise(() => undefined);
    const { ui, until, scans } = await startApp(services);
    await ui.submit('/audit ../my shop');
    await waitUntil(() => ui.frame().includes('Reading the code'), () => ui.frame());
    await ui.type(KEYS.escape, 60);
    await until('Press Enter to scan my shop again');
    services.scanGate = undefined;
    await ui.type(KEYS.enter);
    await until('This scan has no findings.');
    assert.deepEqual(scans(), ['scan ../my shop audit=true', 'scan ../my shop audit=true']);
  });

  it('leads back to this folder when another one could not be scanned', async () => {
    const services = twoFolders([]);
    const { scan } = services;
    services.scan = async (request) => {
      if (request.path === '../nope') throw new Error('../nope does not exist');
      return scan(request);
    };
    const { ui, until, scans } = await startApp(services);
    await ui.submit('/scan ../nope');
    await until('Press Enter to scan this folder, or type');
    await ui.type(KEYS.enter);
    await until('This scan has no findings.');
    assert.deepEqual(scans(), ['scan . audit=false']);
  });
});

for (const [columns, rows] of [
  [80, 24],
  [120, 40],
] as const) {
  describe(`the app opened in a home folder at ${columns} by ${rows}`, () => {
    it('leads to the folder of a project instead of a scan that cannot work', async () => {
      const services = new FakeServices();
      const { scan } = services;
      services.repo = { root: '/home/user', trusted: false, canTrust: false, holdsRecords: true };
      services.findingList = [];
      services.settings = { ...services.settings, setup_revision: 0 };
      services.scan = async (request) => {
        if (request.path === '.') throw new UsageError(HOLDS_RECORDS);
        return { ...(await scan.call(services, request)), root: '/work/shop' };
      };
      const { ui, until, screen, scans } = await startApp(services, columns, rows);
      const said = (): string => allOutput(ui.frames).replace(/[│\s]+/g, ' ');
      const dead = /scan this folder|scan user/i;
      await ui.type(KEYS.enter);
      await until('Press Enter to scan the folder of a project, or type / for commands');
      assert.match(said(), /so it cannot scan it as a whole\. To scan a project, type \/scan and its path/);
      assert.doesNotMatch(said(), dead);
      await ui.type(KEYS.enter);
      await until('> /scan');
      await ui.type(KEYS.ctrlC);

      await ui.submit('/findings');
      await until('Press Enter to show every command, or type / for commands');
      assert.match(screen(), /\/scan <folder> scan the folder of a project/);
      assert.match(said(), /There are no results yet: type \/scan and the path of a project\./);
      await ui.submit('/scan');
      await until('scan the folder of a project');
      assert.match(said(), /The scan did not complete: HunterKai keeps its own records in this folder/);
      await until('Press Enter to show every command, or type / for commands');
      assert.doesNotMatch(screen(), dead);

      await ui.submit('/scan ../shop');
      await until('This scan has no findings.');
      await ui.type(KEYS.escape, 60);
      await until('Press Enter to scan shop again');
      assert.deepEqual(scans(), ['scan ../shop audit=false']);
    });
  });
}

describe('a file for an agent', () => {
  it('is waited for only in its own folder', async () => {
    const services = twoFolders();
    const { ui, until, screen } = await startApp(services);
    await ui.submit('/scan');
    await until('Enter read it');
    await ui.type('w');
    await until('Go on?');
    await ui.type('y');
    await until('Press Enter to scan again and see what is left, when your agent is done');

    await ui.submit('/scan ../my shop');
    await until('Enter read it');
    await ui.type(KEYS.escape, 60);
    await until('Press Enter to read the 4 findings');
    assert.match(screen(), /\/handover give the first 3 to your coding agent/);

    await ui.submit('/scan');
    await until('Enter read it');
    await ui.type(KEYS.escape, 60);
    await until('Press Enter to scan again and see what is left, when your agent is done');
    await ui.type(KEYS.enter);
    await until('still found');
    await ui.type(KEYS.escape, 60);
    await until('Press Enter to read the 4 findings');
    assert.ok(services.calls.includes('compareHandover /work/project'));
  });
});
