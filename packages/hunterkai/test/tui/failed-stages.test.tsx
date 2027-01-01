/** A scan in which a stage failed never reads in the terminal app as if nothing was found. */

import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { App } from '../../src/tui/app.js';
import { AppController } from '../../src/tui/app-controller.js';
import type { ScanSummary } from '../../src/types.js';
import { EVERY_FEATURE, FakeServices, KEYS, openScreen, scanReading, settle, waitUntil } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const FAILURE = 'The search for data flows failed, so only local rules were checked and findings may be missing.';
/** The sentence as the screen shows it, whose lines may break anywhere between two words. */
const SHOWN = new RegExp(FAILURE.replaceAll('.', '\\.').split(' ').join('[\\s│]+'), 'g');

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

/** The app after a scan whose summary holds `change`, with the list of its findings closed again when it has any. */
async function scanned(services: FakeServices, change: Partial<ScanSummary>) {
  const scan = services.scan.bind(services);
  services.scan = async (request) => {
    const { summary, ...outcome } = await scan(request);
    assert.ok(summary !== undefined);
    return { ...outcome, summary: { ...summary, ...change } };
  };
  const app = await opening(services);
  await app.ui.submit('/scan');
  await app.until('Scan s-fake-1');
  await app.until('Esc  close');
  if (services.findingList.length > 0) await app.ui.type(KEYS.escape);
  return app;
}

async function opening(services: FakeServices) {
  const controller = new AppController(services, { version: '0.1.0', features: EVERY_FEATURE, exitWindowMs: 300 });
  const ui = renderForTest(<App controller={controller} services={services} />);
  opened.push(ui);
  await controller.start();
  await settle();
  const until = (text: string) => waitUntil(() => ui.frame().includes(text), () => ui.frame());
  return { ui, until };
}

describe('a scan in which a stage failed, in the app', () => {
  it('says what failed in the empty list, in what the scan says and in the status bar', async () => {
    const services = new FakeServices();
    services.findingList = [];
    const { ui, until } = await scanned(services, { failures: [FAILURE], notices: [FAILURE] });
    await until('This scan has no findings.');
    const list = openScreen(ui.frame());
    assert.match(list, /That does not mean the code is secure\./);
    assert.match(list.replace(/[│\s]+/g, ' '), /A part of this scan failed, so findings can be missing\./);
    assert.equal(list.match(SHOWN)?.length, 1, 'the notices hold the sentence too, and it is said once');
    assert.match(list, /0 findings, not complete/);
    await ui.type(KEYS.escape);
    assert.match(ui.frame(), /Scan of project \(not complete\)/);
  });

  it('says so of a scan that was made before the app was opened', async () => {
    const services = new FakeServices();
    services.findingList = [];
    services.scanReading = scanReading({ failures: [FAILURE] });
    services.earlier = { scanId: 's-earlier', root: services.repo.root, audit: false, trusted: false, earlier: { startedAt: new Date(2026, 10, 30, 15, 41) } };
    const { ui, until } = await opening(services);
    // With the model and the spend the bar has no room for when that was. The line above the box says it.
    await until('0 findings, not complete');
    assert.match(ui.frame(), /The last scan of this folder, on 30 November at 15:41: no findings\./);
    await ui.submit('/findings');
    await until('This scan has no findings.');
    assert.match(ui.frame(), SHOWN);
    await ui.type(KEYS.escape);

    services.routeList = [];
    await ui.submit('/routes');
    await until('Routes of scan s-earlier');
    assert.match(ui.frame(), new RegExp(`${SHOWN.source}[\\s│]+The scan found no route\\.`));
    await ui.submit('/baseline');
    await until('No baseline written: scan s-earlier is not complete.');
    await ui.submit('/policy draft');
    await until('No draft written: scan s-earlier is not complete.');
    assert.ok(!services.calls.some((call) => call.startsWith('writeBaseline')), services.calls.join(', '));
    assert.equal(services.drafts.length, 0);
  });

  it('does not read an empty route inventory as a project without routes', async () => {
    const services = new FakeServices();
    services.routeList = [];
    services.routePointers = [];
    const { ui, until } = await scanned(services, { failures: [FAILURE] });
    await ui.submit('/routes');
    await until('Routes of scan s-fake-1');
    assert.match(ui.frame(), new RegExp(`${SHOWN.source}[\\s│]+The scan found no route\\.`));
    assert.doesNotMatch(ui.frame(), /Either the project serves none/);
    await ui.submit('/routes pointers');
    await until('Assist pointers of scan s-fake-1');
    assert.match(ui.frame(), new RegExp(`${SHOWN.source}[\\s│]+No Assist pointer is listed\\.`));
  });

  it('takes no baseline and no draft policy from it, without asking', async () => {
    const services = new FakeServices();
    const { ui, until } = await scanned(services, { failures: [FAILURE] });
    await ui.submit('/baseline');
    await until('No baseline written: scan s-fake-1 is not complete.');
    await ui.submit('/policy draft');
    await until('No draft written: scan s-fake-1 is not complete.');
    assert.doesNotMatch(ui.frame(), /Write the baseline\?|Write a draft route policy\?/);
    assert.ok(!services.calls.some((call) => call.startsWith('writeBaseline')), services.calls.join(', '));
    assert.equal(services.drafts.length, 0);
  });

  it('is named before a list of accepted findings that compares with it', async () => {
    const services = new FakeServices();
    const dismissals = services.listDismissals.bind(services);
    services.listDismissals = async (root) => ({ ...(await dismissals(root)), failures: [FAILURE] });
    const baseline = services.readBaseline.bind(services);
    services.readBaseline = async (root) => ({ ...(await baseline(root)), file: 'valid', scan_id: 's-fake-1', failures: [FAILURE] });
    const { ui } = await scanned(services, {});
    for (const [command, counts] of [
      ['/dismiss list', '1 dismissal\\(s\\)'],
      ['/baseline show', '0 entries'],
    ] as const) {
      await ui.submit(command);
      const list = new RegExp(`Scan s-fake-1 is not complete, [\\s\\S]+${SHOWN.source}[\\s│]+${counts}`);
      await waitUntil(() => list.test(ui.frame()), () => ui.frame());
    }
  });

  it('does not call an incomplete re-derivation a match', async () => {
    const services = new FakeServices();
    services.verifyResult = { ...services.verifyResult, ok: false, failures: [FAILURE] };
    const { ui, until } = await scanned(services, {});
    await ui.submit('/verify');
    await until('Verify: 0 difference(s), but the re-derivation is not complete');
  });

  it('shows a complete scan as before', async () => {
    const services = new FakeServices();
    services.findingList = [];
    const { ui, until } = await scanned(services, {});
    await until('This scan has no findings.');
    assert.match(ui.frame(), /mode offline · model none · spent \$0\.00 of \$10\.00 · 0 findings/);
    assert.doesNotMatch(ui.frame(), /not complete|may be missing/);
  });
});
