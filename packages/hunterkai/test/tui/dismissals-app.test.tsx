/** Dismissing findings from the results: the reason, the question, and what the list shows afterwards. */

import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import type { DismissalList } from '../../src/engine/review-schema.js';
import { AppController } from '../../src/tui/app-controller.js';
import { App } from '../../src/tui/app.js';
import { FakeServices, KEYS, NO_MODEL_FEATURES, openScreen, settle, waitUntil } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];
afterEach(() => {
  for (const screen of opened.splice(0)) screen.unmount();
});

async function atResults(services = new FakeServices(), { columns = 100, rows = 40, scan = '/scan' } = {}) {
  const controller = new AppController(services, { version: '0.1.0', features: NO_MODEL_FEATURES, exitWindowMs: 300 });
  const ui = renderForTest(<App controller={controller} services={services} />, columns, rows);
  opened.push(ui);
  await controller.start();
  await settle();
  const until = (text: string | RegExp): Promise<void> =>
    waitUntil(
      () => (typeof text === 'string' ? screen().includes(text) : text.test(screen())),
      () => ui.frame(),
    );
  /** What is on the screen below the transcript, its rows joined. */
  const screen = (): string => openScreen(ui.frame()).replace(/\s*│\n?\s*│?\s*/g, ' ').replace(/\s+/g, ' ');
  const said = (): string => controller.getSnapshot().entries.map((entry) => ('text' in entry ? entry.text : '')).join('\n');
  await ui.submit(scan);
  await until('Enter read it');
  return { ui, controller, services, until, screen, said };
}

const TRUSTED = (): FakeServices => {
  const services = new FakeServices();
  services.repo = { ...services.repo, trusted: true };
  return services;
};
/** What was recorded. */
const records = (services: FakeServices): string[] => services.calls.filter((c) => /^(dismiss|removeDismissal|trustFolder)/.test(c));

for (const [columns, rows] of [
  [80, 24],
  [120, 40],
] as const) {
  describe(`dismissing a finding at ${columns} by ${rows}`, () => {
    it('asks for the reason, shows what is written, and goes on with the next finding', async () => {
      const { ui, services, until, screen, said } = await atResults(TRUSTED(), { columns, rows });
      assert.match(screen(), /▌ CRITICAL SQL injection/);
      await ui.type('d');
      await until('Why is this finding harmless?');
      assert.match(screen(), /CRITICAL SQL injection: request data reaches a query app\/db\.py:31 (?:· )?possible (?:· )?HK-0002 Dismissing closes a finding\. It does not fix it, so read the code first\./);
      assert.match(screen(), /Enter go on Esc back/);
      await ui.type(KEYS.enter);
      await until('Write a short reason, or press Esc to go back.');
      await ui.type('the value is a number');
      await ui.type(KEYS.enter);
      await until('Dismiss this finding?');
      assert.match(screen(), /HK-0002 SQL injection.* Reason: the value is a number By: tester \(your user name on this computer\) HunterKai writes this into the folder \/work\/project, as a file in \.hunterkai\/dismissals\./);
      await ui.type(KEYS.enter);
      await until('Press y or n. Esc means no.');
      assert.deepEqual(records(services), []);
      await ui.type('y');
      await until('Enter read it');
      assert.deepEqual(records(services), ['dismiss s-fake-1 HK-0002 the value is a number']);
      assert.match(screen(), rows > 30 ? /4 findings in project, 2 to read first .*CRITICAL █+ 1 MEDIUM █+ 1 / : /4 findings, 2 to read first: 1 critical, 1 medium\./);
      assert.match(screen(), /▌ CRITICAL Command injection/, 'the next finding is selected');
      assert.match(said(), /Dismissed HK-0002: wrote \.hunterkai\/dismissals\/hk1-000000000000000000000002\.json\. Commit it to share it\./);
      await ui.type('G');
      assert.match(screen(), /Closed \(1\): 1 dismissed ▌ CRITICAL \[dismissed\] SQL injection/, 'the finding is closed at once');
      const closed = screen();
      await ui.type('d');
      await until('Open this finding again?');
      assert.match(
        screen(),
        /HK-0002 SQL injection.* Reason: checked upstream By: tester HunterKai deletes \.hunterkai\/dismissals\/hk1-000000000000000000000002\.json in the folder \/work\/project, and the reason with it\. The next scan lists the finding as open\./,
      );
      assert.match(screen(), /Open it again\? y delete the dismissal n keep it closed/);
      await ui.type(KEYS.enter);
      await until('Press y or n. Esc means no.');
      await ui.type(KEYS.escape, 60);
      await until('Closed (1): 1 dismissed');
      assert.equal(screen(), closed);
      assert.match(said(), /Not opened again\. Nothing was changed\.$/);
      assert.equal(records(services).length, 1, 'a slip of the finger loses nothing');
      await ui.type('d');
      await until('Open this finding again?');
      await ui.type('y');
      await until(rows > 30 ? '4 findings in project, 3 to read first' : '4 findings, 3 to read first: 2 critical, 1 medium.');
      assert.deepEqual(records(services).slice(1), ['removeDismissal HK-0002']);
      assert.match(screen(), /▌ CRITICAL SQL injection/, 'the same finding is still selected');
    });

    it('changes nothing after Esc or n, and goes back to where it was', async () => {
      const { ui, services, until, screen } = await atResults(TRUSTED(), { columns, rows });
      await ui.type(KEYS.down);
      await ui.type(KEYS.enter);
      await until('What is wrong');
      const page = screen();
      await ui.type('d');
      await until('Why is this finding harmless?');
      await ui.type(KEYS.escape, 60);
      await until('What is wrong');
      assert.equal(screen(), page);
      await ui.type('d');
      await ui.type('no reason at all');
      await ui.type(KEYS.enter);
      await until('Dismiss this finding?');
      await ui.type(KEYS.escape, 60);
      await until('What is wrong');
      assert.equal(screen(), page);
      assert.deepEqual(records(services), []);
    });
  });
}

describe('opening a finding again', () => {
  /** The list with its only closed finding selected, and the services with the dismissals in `list`. */
  async function atClosed(list: () => Promise<DismissalList>) {
    const services = TRUSTED();
    services.findingList = services.findingList.map((f) => (f.id === 'HK-0002' ? { ...f, disposition: 'human_dismissed' as const } : f));
    services.listDismissals = list;
    const app = await atResults(services);
    await app.ui.type('G');
    await app.until('▌ CRITICAL [dismissed] SQL injection');
    await app.ui.type('d');
    return app;
  }
  const none = { active: 0, lapsed: 0, no_finding: 0, not_checked: 0, invalid: 0, capped: 0 };

  it('deletes nothing when no dismissal is recorded, or when they cannot be read', async () => {
    const gone = await atClosed(async () => ({ scan_trusted: true, total: 0, offset: 0, counts: none, dismissals: [] }));
    await settle();
    await gone.until('▌ CRITICAL [dismissed] SQL injection');
    assert.match(gone.said(), /No dismissal of hk1-000000000000000000000002 is recorded\. Nothing was changed\./);
    const failed = await atClosed(async () => {
      throw new Error('the engine stopped');
    });
    await settle();
    await failed.until('▌ CRITICAL [dismissed] SQL injection');
    assert.match(failed.said(), /cannot read the dismissals: the engine stopped/);
    assert.deepEqual([...records(gone.services), ...records(failed.services)], []);
  });

  it('still asks when the folder has more dismissals than were listed', async () => {
    const { until, screen, ui, services } = await atClosed(async () => ({ scan_trusted: true, total: 1001, offset: 0, counts: none, dismissals: [] }));
    await until('Open this finding again?');
    assert.match(screen(), /so it cannot show the reason of this one\. HunterKai deletes the file of the dismissal in the folder \/work\/project, and the reason with it\./);
    await ui.type('n');
    await until('▌ CRITICAL [dismissed] SQL injection');
    assert.deepEqual(records(services), []);
  });
});

describe('a dismissal in a folder nobody trusts yet', () => {
  it('asks for the trust it needs, once', async () => {
    const { ui, services, until, said } = await atResults();
    const dismiss = async (): Promise<void> => {
      await ui.type('d');
      await until('Why is this finding harmless?');
      await ui.type('looked at it');
      await ui.type(KEYS.enter);
      await until('Dismiss this finding?');
      await ui.type('y');
    };
    await dismiss();
    await until('Do you trust it?');
    await until('HunterKai therefore uses them only in a folder you trust. Otherwise the next scan lists the finding again.');
    await ui.type('n');
    await until('Enter read it');
    assert.match(said(), /The dismissal is kept, but scans ignore it and list the finding again until you trust this folder: \/setup asks\./);
    await dismiss();
    await until('Enter read it');
    assert.equal(records(services).length, 2, 'the second one asks nothing more');
    assert.ok(!records(services).some((c) => c.startsWith('trustFolder')));
  });

  it('keeps a yes, so that starting an agent does not ask again', async () => {
    const services = new FakeServices();
    services.handover = { ...services.handover, needsTrust: true };
    const { ui, until, controller } = await atResults(services);
    await ui.type('d');
    await until('Why is this finding harmless?');
    await ui.type('looked at it');
    await ui.type(KEYS.enter);
    await until('Dismiss this finding?');
    await ui.type('y');
    await until('Do you trust it?');
    await ui.type('y');
    await until('Enter read it');
    assert.ok(services.calls.includes('trustFolder /work/project'));
    await ui.type('a');
    await until('to your coding agent');
    await ui.type(KEYS.enter);
    await until('Go on?');
    assert.equal(controller.getSnapshot().status.trusted, true);
  });

  it('is only told about it after /audit, which ignores the settings of a folder', async () => {
    const { ui, services, until, screen } = await atResults(new FakeServices(), { scan: '/audit' });
    await ui.type('d');
    await until('Why is this finding harmless?');
    await ui.type('looked at it');
    await ui.type(KEYS.enter);
    await until('Dismiss this finding?');
    assert.match(screen(), /\/audit ignores the settings a folder brings itself, this one too\./);
    await ui.type('y');
    await until('Enter read it');
    assert.deepEqual(records(services), ['dismiss s-fake-1 HK-0002 looked at it']);
  });
});
