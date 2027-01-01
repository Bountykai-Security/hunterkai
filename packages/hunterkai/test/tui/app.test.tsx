import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { App } from '../../src/tui/app.js';
import { AppController } from '../../src/tui/app-controller.js';
import { isDisplaySafe } from '../../src/tui/sanitize.js';
import type { DiffSummary, Disposition, Finding } from '../../src/types.js';
import { EVERY_FEATURE, FakeServices, KEYS, allOutput, badged, openScreen, scanReading, settle, summaryOf, waitUntil } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';
import { defaultFindings } from '../support/mock-engine.js';

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

async function startApp(services = new FakeServices()) {
  const controller = new AppController(services, { version: '0.1.0', features: EVERY_FEATURE, exitWindowMs: 300 });
  const ui = renderForTest(<App controller={controller} services={services} />);
  opened.push(ui);
  await controller.start();
  await settle();
  const until = (text: string | RegExp) =>
    waitUntil(
      () => (typeof text === 'string' ? ui.frame().includes(text) : text.test(ui.frame())),
      () => ui.frame(),
    );
  return { ui, controller, services, until };
}

/**
 * Scan while somebody types a command: the results do not open by themselves then, so the scan itself
 * says which findings to read first. Returns what it says.
 */
async function scanWhileTyping({ ui, services, until }: Awaited<ReturnType<typeof startApp>>): Promise<string> {
  let release: () => void = () => undefined;
  services.scanGate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const ready = 'The results are ready: type /findings to read them.';
  const before = ui.frame().split(ready).length;
  await ui.submit('/scan');
  await until('Reading the code');
  await ui.type('/findings');
  release();
  await waitUntil(() => ui.frame().split(ready).length > before, () => ui.frame());
  return ui.frame().slice(ui.frame().lastIndexOf('Scan of project'), ui.frame().lastIndexOf(ready));
}

describe('main screen', () => {
  it('shows the banner, the input box and the status bar', async () => {
    const { ui } = await startApp();
    const frame = ui.frame();
    assert.match(frame, /HunterKai/);
    assert.match(frame, /Never runs the code it scans · no telemetry · scans offline by default/);
    assert.match(frame, /Press Enter to scan this folder, ask about the code, or type \/ for commands/);
    assert.match(frame, /project · untrusted · mode offline · model none · spent \$0\.00 of \$10\.00 · no scan yet/);
  });

  it('answers free text in offline mode with what chat needs and how to add it', async () => {
    const { ui, services, until } = await startApp();
    await ui.submit('is the login safe?');
    await until('Chat needs a model');
    const frame = ui.frame();
    assert.match(frame, /> is the login safe\?/);
    assert.match(frame, /\/setup/);
    assert.match(frame, /\/mode byok or \/mode local/);
    assert.ok(!services.calls.some((c) => c.startsWith('openChat')), 'no chat session is opened offline');
  });

  it('lists matching commands as you type and completes with Tab', async () => {
    const { ui, services, until } = await startApp();
    await ui.type('/fi');
    let frame = ui.frame();
    assert.match(frame, /\/findings/);
    assert.match(frame, /\/fix +let your model propose a change/);
    assert.doesNotMatch(frame, /\/coverage/);
    await ui.type(KEYS.down);
    assert.match(ui.frame(), /\/fix <id>/, 'the chosen one says what it takes');
    await ui.type(KEYS.tab);
    frame = ui.frame();
    assert.match(frame, /> \/fix/);
    await ui.type(KEYS.escape, 60);
    await ui.type(KEYS.escape, 60);
    await ui.type('/sc');
    await ui.type(KEYS.enter);
    await until('Scan s-fake-1');
    assert.ok(services.calls.includes('scan . audit=false'), 'Enter on a complete suggestion runs it');
  });

  it('scrolls the command menu over every command', async () => {
    const { ui, until } = await startApp();
    await ui.type('/');
    await until('1 of 20 · ↑↓ for more');
    const offered = new Set<string>();
    for (let i = 0; i < 20; i += 1) {
      const highlighted = /▌ (\/\w+)/.exec(ui.frame())?.[1] ?? 'none';
      offered.add(highlighted);
      await ui.type(KEYS.down);
    }
    assert.equal(offered.size, 20, [...offered].join(' '));
    for (const name of ['/handover', '/mode', '/model', '/budget', '/setup', '/help', '/exit']) assert.ok(offered.has(name), name);
    assert.match(ui.frame(), /▌ \/scan/, 'the highlight comes back to the first one');
    await ui.type(KEYS.up);
    assert.match(ui.frame(), /▌ \/exit/);
  });

  it('runs a line whose Enter arrives in one chunk with its text', async () => {
    const { ui, services, until } = await startApp();
    await ui.type('/scan\r');
    await until('Scan s-fake-1');
    await ui.type('/explain HK-0002\r\n');
    await until('Evidence chain of HK-0002');
    // The Enter of one line, a whole line, and the start of the next.
    await ui.type('/cover');
    await ui.type('age\r/bud');
    await until('Which files were read');
    assert.match(ui.frame(), /> \/bud/);
    await ui.type('get\n');
    await until('Spent $0.00 of the $10.00 cap');
    assert.deepEqual(services.calls.filter((c) => /^(scan|explain) /.test(c)), ['scan . audit=false', 'explain s-fake-1 HK-0002']);
  });

  it('keeps the lines of a paste together, however it ends', async () => {
    const { ui, services } = await startApp();
    await ui.type('\u001b[200~first line\r\n/exit\r\n\u001b[201~');
    assert.match(ui.frame(), /first line/);
    assert.match(ui.frame(), /\/exit/);
    assert.ok(!services.calls.includes('close'));
    assert.match(ui.frame(), /no scan yet/, 'nothing was submitted');
  });

  it('recalls earlier input with the up arrow', async () => {
    const { ui, until } = await startApp();
    await ui.submit('/help');
    await until('Commands');
    await ui.type(KEYS.up);
    assert.match(ui.frame(), /> \/help/);
  });

  it('scans with progress, then shows an honest summary', async () => {
    const services = new FakeServices();
    let release: () => void = () => undefined;
    services.scanGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const { ui, until } = await startApp(services);
    await ui.submit('/scan');
    await until(/■ Reading the code +1 of 4 files/);
    assert.match(ui.frame(), /\/\/\/ Hunting in project +0:00\n/);
    assert.match(ui.frame(), /█░+ +25%\n/, 'the engine has read a quarter of the files');
    assert.match(ui.frame(), /√ Looking for the files\n/);
    assert.match(ui.frame(), /· Saving the result\n/);
    assert.match(ui.frame(), /Esc +stops the scan/);
    assert.match(ui.frame(), /mode offline .* scanning/);
    release();
    await until('Scan s-fake-1 took');
    const frame = ui.frame().replace(/\s+/g, ' ');
    assert.doesNotMatch(frame, /Hunting|Reading the code/, 'nothing of the running scan stays on screen');
    assert.match(frame, /Scan of project/);
    assert.match(frame, /4 findings, 3 to read first: 2 critical, 1 medium\./);
    assert.match(frame, /3 of 4 files of code were read in full\. Findings can be missing in app\/legacy\.py \(read only in part: it has code that HunterKai's parser could not read\)\./);
    assert.match(frame, /HunterKai has not judged them, and some can be false alarms\./);
    assert.doesNotMatch(frame, /tier|Plausible|misuse present/i);
    assert.match(frame, /· 4 findings/);
    assert.match(frame, /Enter read it/, 'the results open by themselves');
    const said = ui.frame().slice(ui.frame().indexOf('Scan of project'), -openScreen(ui.frame()).length);
    assert.doesNotMatch(said, /HK-|lists them/, 'the list below shows the findings, so they do not stand there twice');
  });

  it('says what to do next, and does the first of it on Enter', async () => {
    const services = new FakeServices();
    const { ui, until } = await startApp(services);
    await until('Press Enter to scan this folder, ask about the code, or type / for commands');
    assert.match(ui.frame(), /▌ Hunt +scan this folder now, it changes nothing in it/);
    await ui.type(KEYS.enter);
    await until('Enter  read it');
    assert.deepEqual(services.calls.filter((c) => c.startsWith('scan ')), ['scan . audit=false']);
    await ui.type(KEYS.escape);
    await until('Press Enter to read the 4 findings');
    assert.match(ui.frame(), /Hunt again +scan this folder again/);
    await ui.type(KEYS.enter);
    await until('Enter  read it');
    await ui.type('s');
    await waitUntil(() => services.calls.filter((c) => c.startsWith('scan ')).length === 2, () => ui.frame());
    services.findingList = [];
    await until('Enter  read it');
    await ui.type('s');
    await until('This scan has no findings.');
    await ui.type(KEYS.escape);
    await until('Press Enter to scan this folder again');
    assert.match(ui.frame(), /Last results +no findings: see which files were read/);
  });

  it('never covers a command somebody is typing with the results', async () => {
    const services = new FakeServices();
    let release: () => void = () => undefined;
    services.scanGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const { ui, until } = await startApp(services);
    await ui.submit('/scan');
    await until('Reading the code');
    await ui.type('/expl');
    release();
    await until('The results are ready: type /findings to read them.');
    assert.match(ui.frame(), /> \/expl/);
    assert.doesNotMatch(ui.frame(), /Enter +read it/);
  });

  it('lists the most severe open findings of a scan, and says how many of the list are not open', async () => {
    const services = new FakeServices();
    const [base] = defaultFindings();
    const closed: Disposition[] = ['human_dismissed', 'human_dismissed', 'baselined', 'human_dismissed', 'refuted_with_engine_certificate'];
    services.findingList = [...closed, 'open' as const, 'open' as const].map((disposition, i) => ({
      ...(base as Finding),
      id: `HK-000${i + 1}`,
      occurrence_id: `hk1-00000000000000000000020${i}`,
      disposition,
      severity: i < closed.length ? 'critical' : i === 5 ? 'high' : 'low',
      title: `Finding number ${i + 1}`,
    }));
    const app = await startApp(services);
    const { ui, until } = app;
    const block = await scanWhileTyping(app);
    assert.deepEqual(badged(block), ['HK-0006 HIGH', 'HK-0007 LOW'], 'only open findings are listed');
    assert.match(block, /HIGH +█+ {2}1\n +LOW +█+ {2}1\n/, 'and only those are in the bars');
    assert.match(block, /7 findings, 2 to read first: 1 high, 1 low\./);
    assert.match(block, /and 5 more: \/findings lists them all\./);
    await ui.type(KEYS.enter);
    await until('Enter  read it');
    const list = openScreen(ui.frame());
    assert.match(list, /HIGH +Finding number 6 .*\n.*LOW +Finding number 7 /, 'the open ones come first');
    assert.match(list, /Closed \(5\): 3 dismissed, 1 baselined, 1 refuted/);
    for (const row of ['[dismissed] Finding number 1', '[baselined] Finding number 3', '[refuted] Finding number 5']) {
      assert.ok(list.includes(row), `${row}:\n${list}`);
    }
  });

  it('lists only what a report lists by default after a scan, however severe the rest is', async () => {
    const services = new FakeServices();
    const [base] = defaultFindings();
    const finding = (i: number, fields: Partial<Finding>): Finding => ({
      ...(base as Finding),
      id: `HK-000${i}`,
      occurrence_id: `hk1-00000000000000000000030${i}`,
      title: `Finding number ${i}`,
      ...fields,
    });
    const held = [3, 4, 5, 6, 7].map((i) => finding(i, { severity: 'critical', tier: 'plausible', blocking_cause: 'held-rule' }));
    services.findingList = [
      finding(1, { severity: 'medium', tier: 'misuse-present' }),
      finding(2, { severity: 'high', tier: 'candidate' }),
      ...held,
      finding(8, { severity: 'critical', tier: 'assist' }),
    ];
    const app = await startApp(services);
    const { ui, until } = app;
    const backToTheInput = async (): Promise<void> => {
      await ui.type(KEYS.enter);
      await until('Enter  read it');
      await ui.type(KEYS.escape);
      await until(/│ > /);
    };
    const first = await scanWhileTyping(app);
    assert.deepEqual(badged(first), ['HK-0002 HIGH', 'HK-0001 MEDIUM'], first);
    assert.match(first, /and 6 more: \/findings lists them all\./);
    assert.match(first, /8 findings, 2 to read first: 1 high, 1 medium\./);

    // Nothing to list: the findings are still counted, and the way to them is still said.
    await backToTheInput();
    services.findingList = held;
    const second = await scanWhileTyping(app);
    assert.match(second, /5 findings, none to read first: HunterKai is less sure of them\./);
    assert.deepEqual(badged(second), [], second);
    assert.doesNotMatch(second, /█/, 'no bar for findings that HunterKai is less sure of');
    assert.match(second, /\/findings lists them\./);
    await backToTheInput();
    services.findingList = held.slice(0, 1);
    const third = await scanWhileTyping(app);
    assert.match(third, /1 finding, none to read first: HunterKai is less sure of it\./);
    assert.match(third, /HunterKai has not judged it, and it can be a false alarm\./);
    assert.match(third, /\/findings shows it\./);
  });

  it('cancels a running scan with Esc', async () => {
    const services = new FakeServices();
    services.scanGate = new Promise<void>(() => undefined);
    const { ui, until } = await startApp(services);
    await ui.submit('/audit');
    await until(/Esc +stops the scan/);
    await ui.type(KEYS.escape, 80);
    await until('Scan cancelled');
    assert.doesNotMatch(ui.frame(), /Hunting|Reading the code/);
    assert.match(ui.frame(), /last scan cancelled/);
  });

  it('explains a finding and shows the coverage ledger', async () => {
    const { ui, services, until } = await startApp();
    await ui.submit('/explain HK-0002');
    await until('There are no results yet');
    await ui.submit('/scan');
    await until('Scan s-fake-1');
    await ui.submit('/explain hk-0002');
    await until('Evidence chain of HK-0002');
    assert.ok(services.calls.includes('explain s-fake-1 HK-0002'));
    await ui.submit('/explain not-an-id');
    await until('is not a finding id');
    await ui.submit('/coverage');
    await until('Which files were read');
    const read = ui.frame();
    assert.match(read, /3 of 4 files of code were read in full\. Findings can be missing in app\/legacy\.py/);
    assert.match(read, /HunterKai does not find every weakness: code that was read can still have one\./);
    assert.doesNotMatch(read, /ledger|Candidates|capped/, 'the words of the engine come only with the details');
    await ui.submit('/coverage details');
    await until('Coverage ledger of scan s-fake-1');
    assert.match(ui.frame(), /Candidates: 3, each in exactly one state/);
    await ui.submit('/coverage everything');
    await until("Use /coverage to see which files were read, or /coverage details for the engine's own record.");
  });

  it('says every reason for which review records may lapse after a scan', async () => {
    const services = new FakeServices();
    services.review = { dismissed: 0, baselined: 0, lapsed: 1 };
    const { ui, until } = await startApp(services);
    await ui.submit('/scan');
    await until('1 earlier decision to close a finding does not count any more, because the code or the finding changed');
  });

  it('dismisses a finding only after the person says yes on this terminal', async () => {
    const { ui, services, until } = await startApp();
    await ui.submit('/dismiss HK-0002 checked upstream');
    await until('There are no results yet');
    await ui.submit('/scan');
    await until('Scan s-fake-1');
    await ui.submit('/dismiss HK-0002');
    await until('A dismissal needs a reason');
    await ui.submit('/dismiss HK-0002 checked upstream');
    await until('Dismiss this finding?');
    await ui.type('n');
    await until('Not dismissed. Nothing was changed.');
    assert.ok(!services.calls.some((c) => c.startsWith('dismiss ')), 'no answer, no record');
    await ui.submit('/dismiss HK-0002 checked upstream');
    await until('Dismiss this finding?');
    assert.match(ui.frame(), /Reason: checked upstream/);
    await ui.type('y');
    await until('Dismissed HK-0002');
    assert.ok(services.calls.includes('dismiss s-fake-1 HK-0002 checked upstream'));
    // The dismissal is a file in a folder nobody trusts yet.
    await until('Do you trust it?');
    await ui.type('n');
    await until('scans ignore it and list the finding again until you trust this folder');
    await ui.submit('/dismiss list');
    await until('LAPSED (the evidence, the scope');
    await ui.submit('/dismiss remove HK-0002');
    await until('the finding is open again');
    assert.ok(services.calls.includes('removeDismissal HK-0002'));
  });

  it('writes a baseline after asking, and re-derives the last scan with /verify', async () => {
    const services = new FakeServices();
    const { ui, until } = await startApp(services);
    await ui.submit('/verify');
    await until('There are no results yet');
    await ui.submit('/scan');
    await until('Scan s-fake-1');
    await ui.submit('/baseline');
    await until('Write the baseline?');
    assert.match(ui.frame().replace(/[│\s]+/g, ' '), /when and by whom it was accepted: tester \(your user name on this computer\)\. It holds no code\./);
    await ui.type('y');
    await until('Wrote .hunterkai/baseline.json');
    assert.ok(services.calls.includes('writeBaseline /work/project s-fake-1'));
    await ui.submit('/baseline show');
    await until('No baseline yet');
    await ui.submit('/verify');
    await until('Verify: no difference');
    services.verifyResult = {
      ...services.verifyResult,
      ok: false,
      differences_total: 1,
      differences: [{ kind: 'file', subject: 'app/db.py', detail: 'an analysed file changed' }],
      text: 'verify: scan s-fake-1 re-derived as scan s-fake-2 differs in 1 place:\n  file app/db.py: an analysed file changed',
    };
    await ui.submit('/verify');
    await until('Verify: 1 difference(s)');
    assert.match(ui.frame(), /file app\/db\.py: an analysed file changed/);
  });

  it('shows and sets the budget, the model and the mode', async () => {
    const services = new FakeServices();
    const { ui, until } = await startApp(services);
    await ui.submit('/budget');
    await until('Spent $0.00 of the $10.00 cap');
    await ui.submit('/budget 2.5');
    await until('The spending cap is now $2.50');
    assert.match(ui.frame(), /spent \$0\.00 of \$2\.50/);
    await ui.submit('/budget lots');
    await until('Budget not changed');
    await ui.submit('/mode byok');
    await until('No anthropic key is set');
    services.model = { ...services.model, keySource: 'environment' };
    await ui.submit('/model claude-opus-5-5');
    await until('The model is now claude-opus-5-5');
    await ui.submit('/mode byok');
    await until('Mode: byok (own API key)');
    assert.match(ui.frame(), /mode byok · model anthropic\/claude-opus-5-5/);
    await ui.submit('/mode BYOK');
    await until('The mode is already byok (own API key)');
    await ui.submit('/mode sideways');
    await until('Unknown mode sideways');
  });

  it('clears the transcript and reports unknown commands', async () => {
    const { ui, controller, until } = await startApp();
    await ui.submit('/nothing');
    await until('Unknown command /nothing');
    await ui.submit('/clear');
    await settle();
    assert.equal(controller.getSnapshot().entries.length, 0);
    assert.equal(controller.getSnapshot().clears, 1);
  });

  it('exits on /exit and after Ctrl+C twice, not once', async () => {
    const { ui, controller } = await startApp();
    await ui.type(KEYS.ctrlC);
    assert.match(ui.frame(), /Press Ctrl\+C again to exit/);
    assert.equal(controller.getSnapshot().phase, 'ready');
    await ui.type(KEYS.ctrlC);
    assert.equal(controller.getSnapshot().phase, 'exiting');

    const second = await startApp();
    await second.ui.type('some text');
    await second.ui.type(KEYS.ctrlC);
    assert.doesNotMatch(second.ui.frame(), /> some text/, 'Ctrl+C first clears the input');
    assert.equal(second.controller.getSnapshot().phase, 'ready');
    await second.ui.submit('/exit');
    assert.equal(second.controller.getSnapshot().phase, 'exiting');
    assert.doesNotMatch(second.ui.frame(), /results are kept/, 'there are none');
  });

  it('leaves no box behind that asks for a key, and says where the results are', async () => {
    const { ui, until } = await startApp();
    await ui.submit('/scan');
    await until('Enter  read it');
    await ui.type(KEYS.escape);
    await until('Press Enter to read the 4 findings');
    await ui.submit('/exit');
    const left = ui.frames.filter((frame) => frame.trim() !== '').at(-1) ?? '';
    assert.match(left, /The results are kept\. To read them again, start HunterKai in \/work\/project\s*$/);
    assert.doesNotMatch(left.slice(left.lastIndexOf('/exit')), /Press Enter|mode offline|╭/);
  });
});

describe('findings browser', () => {
  it('groups by tier, opens the detail view and navigates with the keyboard', async () => {
    const { ui, until } = await startApp();
    await ui.submit('/findings');
    await until('There are no results yet');
    await ui.submit('/scan');
    await until('Enter  read it');
    await ui.submit('/findings');
    await until('Enter  read it');
    let frame = openScreen(ui.frame());
    assert.match(frame, /▌ +CRITICAL +SQL injection/);
    assert.ok(frame.indexOf('SQL injection') < frame.indexOf('Weak hash'), 'the severest first');
    assert.ok(frame.indexOf('Weak hash') < frame.indexOf('Less sure (1)'));

    await ui.type(KEYS.enter);
    frame = ui.frame();
    assert.match(frame, /1 of 4 · HK-0002/);
    assert.match(frame, /What is wrong/);
    assert.match(frame, /Evidence: the path of the data, step by step/);
    assert.match(frame, /How to fix it/);
    await ui.type('e');
    frame = ui.frame();
    assert.match(frame, /Evidence chain \(2 steps, source first\)/);
    assert.match(frame, /tier: candidate, not yet judged/);
    assert.match(frame, /Fix note/);
    assert.match(frame, /precision: unmeasured/);
    await ui.type('e');

    await ui.type('n');
    assert.match(ui.frame(), /2 of 4 · HK-0003/);
    await ui.type('n');
    await ui.type('n');
    frame = ui.frame();
    assert.match(frame, /4 of 4 · HK-0004/);
    assert.match(frame, /less sure: the data passes through a call that HunterKai could not follow/);
    await ui.type(KEYS.escape, 60);
    assert.match(ui.frame(), /4 of 4/);
    await ui.type('g');
    assert.match(ui.frame(), /1 of 4/);
    await ui.type(KEYS.escape, 60);
    await until('ask about the code');
  });

  it('shows the new scan when one finishes while the list is open', async () => {
    const services = new FakeServices();
    const { ui, until } = await startApp(services);
    await ui.submit('/scan');
    await until('Enter  read it');
    const scan = services.scan.bind(services);
    let release: () => void = () => undefined;
    services.scanGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    services.scan = async (request) => ({ ...(await scan(request)), scanId: 's-fake-2' });
    await ui.submit('/scan');
    await until('Reading the code');
    await ui.submit('/findings');
    await until('4 findings in project, 3 to read first');
    services.findingList = defaultFindings().slice(0, 1);
    release();
    await until('1 finding: 1 medium.');
    await until('The open findings list now shows scan s-fake-2');
  });

  it('says plainly when a scan has no findings', async () => {
    const services = new FakeServices();
    services.findingList = [];
    const { ui, until } = await startApp(services);
    await ui.submit('/scan');
    await until('This scan has no findings.');
    assert.match(ui.frame(), /No findings\. That does not mean the code is secure\./);
    assert.match(openScreen(ui.frame()), /That does not mean the code is secure\./);
  });

  it('never lets a scan that read no code look like a clean one', async () => {
    const services = new FakeServices();
    services.findingList = [];
    services.scanReading = scanReading({ code: 0 });
    const { ui, until } = await startApp(services);
    await ui.submit('/scan');
    await until('Nothing was checked: there is no Python, JavaScript or TypeScript code in this folder.');
    assert.match(ui.frame(), /· nothing checked/);
    assert.doesNotMatch(ui.frame(), /no findings/i);
    services.scanReading = scanReading({ unread: [{ path: 'app/main.py', why: 'not read: reading it failed' }], failed: 1 });
    await ui.type('s');
    await until('Nothing was checked: no file of code could be read. app/main.py (not read: reading it failed).');
  });

  it('says that the settings a folder brings itself did not count', async () => {
    const services = new FakeServices();
    services.scanReading = { ...services.scanReading, ignoredSettings: 2 };
    const { ui, until } = await startApp(services);
    await ui.submit('/scan');
    await until('This folder brings its own settings for HunterKai');
    await ui.submit('/audit');
    await until('The settings for HunterKai that this folder brings itself were ignored, as /audit does.');
  });

  it('says beside the counts what they do not cover', async () => {
    const services = new FakeServices();
    services.findingList = [];
    const scan = services.scan.bind(services);
    services.scan = async (request) => {
      const outcome = await scan(request);
      return { ...outcome, summary: { ...summaryOf([]), notices: ['Request data entering through Koa is not followed.'] } };
    };
    const { ui, until } = await startApp(services);
    await ui.submit('/scan');
    await until('Scan s-fake-1');
    assert.match(ui.frame(), /Request data entering through Koa is not followed\./);
  });

  it('escapes hostile repository text everywhere it is shown', async () => {
    const services = new FakeServices();
    const hostile: Finding = {
      ...(defaultFindings()[1] as Finding),
      title: 'Injected \u001b]0;window title\u0007 title',
      location: {
        path: 'app/\u202eyp.nimda\u001b[2J.py',
        span: { start_byte: 1, end_byte: 2, start_line: 7, start_col: 1, end_line: 7, end_col: 2 },
        symbol: 'handler\u200b',
        snippet: 'run(cmd)\u001b[31m\u0007',
      },
    };
    services.findingList = [hostile];
    services.explainText = 'chain \u001b[2J\u202e text';
    const { ui, until } = await startApp(services);
    await ui.submit('/scan');
    await until('Scan s-fake-1');
    await ui.submit('/explain HK-0002');
    await until('Evidence chain of HK-0002');
    await ui.submit('/findings');
    await until('Enter  read it');
    await ui.type(KEYS.enter);
    await until('How to fix it');
    await ui.type('e');
    await until('Evidence chain (2 steps');
    services.notice('engine says \u001b[31mhello\u202e');
    await settle();
    const output = allOutput(ui.frames)
      // Ink's own colouring is the only escape sequence allowed in the output.
      .replace(/\u001b\[[0-9;]*m/g, '');
    assert.ok(isDisplaySafe(output), 'no raw control, bidi or escape characters reach the terminal');
    assert.ok(!output.includes('window title\u0007'));
    assert.match(output, /\\u\{202e\}/);
  });
});

describe('chat and fixes', () => {
  async function byokApp() {
    const services = new FakeServices();
    services.settings = { ...services.settings, mode: 'byok' };
    services.model = { ...services.model, keySource: 'config' };
    const app = await startApp(services);
    await app.ui.submit('/scan');
    await app.until('Enter  read it');
    await app.ui.type(KEYS.escape);
    await app.until('ask about the code');
    return app;
  }

  it('streams the answer, tool calls, AI notes and the measured cost', async () => {
    const { ui, services, until } = await byokApp();
    await ui.submit('where does HK-0002 start?');
    await until('The flow starts at the request.');
    const frame = ui.frame();
    assert.match(frame, /└ explain: evidence chain read/);
    assert.match(frame, /AI note \(written by the model, not checked by the engine\)/);
    assert.match(frame, /spent \$0\.25 of \$10\.00/);
    assert.deepEqual(services.script.sent, ['where does HK-0002 start?']);
    assert.equal(services.script.requests[0]?.scanId, 's-fake-1');
    assert.equal(services.script.requests[0]?.budgetUsd, 10);
  });

  it('shows the proposed diff and applies it only after an explicit yes', async () => {
    const { ui, services, until } = await byokApp();
    await ui.submit('/fix HK-0002');
    await until('Apply this change to your files?');
    const frame = ui.frame();
    assert.match(frame, /Proposed fix for HK-0002 \(\+1 −1 in app\/db\.py\)/);
    assert.match(frame, /Use a bind parameter\./);
    assert.match(frame, /\+ {4}cur\.execute\("SELECT \* FROM t WHERE a = \?", \(q,\)\)/);
    await ui.type(KEYS.enter);
    await ui.type('x');
    assert.deepEqual(services.script.applied, [], 'Enter and other keys do not apply the change');
    await ui.type('y');
    await until('The re-scan no longer reports HK-0002');
    assert.deepEqual(services.script.applied, ['HK-0002']);
    assert.match(ui.frame(), /This does not prove the code is secure/);
  });

  it('rejects the change on n and leaves the files alone', async () => {
    const { ui, services, until } = await byokApp();
    services.script.rescanStillPresent = true;
    await ui.submit('/fix HK-0003');
    await until('Apply this change to your files?');
    await ui.type('n');
    await until('Not applied. Your files are unchanged');
    assert.deepEqual(services.script.rejected, ['HK-0003']);
    assert.deepEqual(services.script.applied, []);
  });

  it('says what it cannot evaluate when the re-scan still lists the finding', async () => {
    const { ui, services, until } = await byokApp();
    services.script.rescanStillPresent = true;
    await ui.submit('/fix HK-0002');
    await until('Apply this change to your files?');
    await ui.type('y');
    await until('Applied. HunterKai still lists this finding.');
    assert.match(
      ui.frame().replace(/\s+/g, ' '),
      /It does not yet evaluate every kind of check, such as one inside a helper function\. Review the change yourself\./,
    );
    assert.doesNotMatch(ui.frame(), /no longer reports/);
  });

  it('does not say that a fixed finding is still reported when the ids do not tell', async () => {
    const { ui, services, until } = await byokApp();
    services.script.rescanStillPresent = true;
    services.script.rescanUnclear = true;
    await ui.submit('/fix HK-0002');
    await until('Apply this change to your files?');
    await ui.type('y');
    await until('Applied, but the re-scan does not say whether HK-0002 is fixed');
    assert.doesNotMatch(ui.frame(), /still reports HK-0002/);
  });

  it('asks before a fix request is sent, showing where it goes and what it holds', async () => {
    const { ui, services, until } = await byokApp();
    services.script.askConsent = true;
    await ui.submit('/fix HK-0002');
    await until('Send this request?');
    let frame = ui.frame();
    assert.match(frame, /Send a fix request for HK-0002\?/);
    assert.match(frame, /To: {4}anthropic\/claude-opus-5-5 at https:\/\/api\.anthropic\.com/);
    assert.match(frame, /Sends: 7 lines from 1 file, 1 secret masked, 912 bytes/);
    assert.match(frame, /app\/db\.py {2}7 lines, 1 secret masked/);
    assert.match(frame, /vendor\/lib\.py \(outside the repository\)/);
    assert.match(frame, /Cost: {2}at most \$0\.04 \(upper bound, counted against your cap\)/);
    await ui.type('v');
    await until('Exactly what is sent for HK-0002');
    frame = ui.frame();
    assert.match(frame, /You propose minimal fixes\./);
    assert.match(frame, /password = \[masked\]/);
    await ui.type(KEYS.enter);
    assert.deepEqual(services.script.consents, [], 'Enter does not send');
    await ui.type(KEYS.escape, 80);
    await until('Send a fix request for HK-0002?');
    await ui.type('y');
    await until('Apply this change to your files?');
    assert.deepEqual(services.script.consents, [{ requestId: 'consent-1', allow: true, remember: false }]);
    assert.match(ui.frame(), /Sent the request for HK-0002 to anthropic\/claude-opus-5-5/);
    await ui.type('n');
    await until('Not applied. Your files are unchanged');
  });

  it('sends nothing when the user declines the fix request', async () => {
    const { ui, services, until } = await byokApp();
    services.script.askConsent = true;
    await ui.submit('/fix HK-0002');
    await until('Send this request?');
    await ui.type('n');
    await until('No fix for HK-0002: you chose not to send the request, so nothing was sent');
    assert.match(ui.frame(), /Not sent\. The fix request for HK-0002 did not leave this machine\./);
    assert.deepEqual(services.script.consents, [{ requestId: 'consent-1', allow: false, remember: false }]);
    assert.deepEqual(services.script.applied, []);
    await ui.submit('/help');
    await until('Commands');
  });

  it('remembers a consent only when asked to', async () => {
    const { ui, services, until } = await byokApp();
    services.script.askConsent = true;
    await ui.submit('/fix HK-0002');
    await until('Send this request?');
    await ui.type('a');
    await until('Apply this change to your files?');
    assert.deepEqual(services.script.consents, [{ requestId: 'consent-1', allow: true, remember: true }]);
    assert.match(ui.frame(), /remembered for this repository/);
  });

  it('never asks for a yes to a change or a request it cannot show in full', async () => {
    const { ui, services, until } = await byokApp();
    const change = services.script.diff;
    const filler = Array.from({ length: 6000 }, () => ' ').join('\n');
    services.script.diff = `${change}${filler}\n+hidden()`;
    await ui.submit('/fix HK-0002');
    await until('the change is too long to show in full');
    assert.deepEqual(services.script.rejected, ['HK-0002']);
    services.script.diff = change;
    services.script.askConsent = true;
    services.script.requestText = 'x'.repeat(2_000_001);
    await ui.submit('/fix HK-0002');
    await until('The fix request is too long to show in full, so it was not sent.');
    await until('nothing was sent');
    assert.deepEqual(services.script.consents, [{ requestId: 'consent-2', allow: false, remember: false }]);
    assert.deepEqual(services.script.applied, []);
    await ui.submit('/help');
    await until('Commands');
  });

  it('needs a model for /fix and says so offline', async () => {
    const { ui, services, until } = await startApp();
    await ui.submit('/fix HK-0002');
    await until('/fix needs a model to write the change');
    assert.deepEqual(services.script.fixes, []);
  });
});

describe('stored conversations', () => {
  const stored = (root: string, records: number, name: string) => ({
    file: `/state/chat/history/${name.repeat(32)}.json`,
    root,
    records,
    bytes: 4096,
  });

  async function appWithConversations() {
    const services = new FakeServices();
    services.conversations = [stored('/work/project', 8, 'a'), stored('/work/other', 2, 'b')];
    return startApp(services);
  }

  it('shows what is stored about this folder and how many other repositories have one', async () => {
    const { ui, until } = await appWithConversations();
    await ui.submit('/history');
    await until('Stored conversations');
    const frame = ui.frame();
    assert.match(frame, /Stored about \/work\/project:/);
    assert.match(frame, /\/work\/project: 8 records, 4\.0 KiB/);
    assert.match(frame, /1 more stored conversation about other repositories\./);
    assert.match(frame, /Delete with \/history delete/);
  });

  it('asks first, naming exactly what would go, and deletes only on y', async () => {
    const { ui, services, until } = await appWithConversations();
    await ui.submit('/history delete');
    await until('Delete the stored conversation of this folder?');
    let frame = ui.frame();
    assert.match(frame, /This deletes the stored conversation about this repository:/);
    assert.match(frame, /\/work\/project: 8 records, 4\.0 KiB \(file \/state\/chat\/history\/a{32}\.json\)/);
    // The box wraps long lines; read them as one.
    const unwrapped = frame.replace(/\s*│\s*\n│\s*/g, ' ');
    assert.match(unwrapped, /Scan results, fix backups, remembered fix consents and your settings are not touched\./);
    assert.ok(!frame.includes('/work/other'), 'the other repository is not named');
    await ui.type(KEYS.enter);
    await ui.type('x');
    assert.equal(services.conversations.length, 2, 'Enter and other keys delete nothing');
    await ui.type('y');
    await until('Stored conversation deleted: 4.0 KiB freed');
    frame = ui.frame();
    assert.match(frame, /Deleted 1 stored conversation:/);
    assert.deepEqual(services.conversations.map((c) => c.root), ['/work/other']);
    assert.ok(services.calls.includes('deleteConversations 1'));
  });

  it('keeps everything on n and on Esc', async () => {
    const { ui, services, until } = await appWithConversations();
    await ui.submit('/history delete');
    await until('Delete the stored conversation of this folder?');
    await ui.type('n');
    await until('Not deleted. Nothing was changed.');
    await ui.submit('/history delete');
    await until('Delete the stored conversation of this folder?');
    await ui.type(KEYS.escape, 80);
    await until('Not deleted. Nothing was changed.');
    assert.equal(services.conversations.length, 2);
    assert.ok(!services.calls.some((c) => c.startsWith('deleteConversations')));
  });

  it('keeps everything when Ctrl+C answers the question', async () => {
    const { ui, services, controller, until } = await appWithConversations();
    await ui.submit('/history delete all');
    await until('Delete every stored conversation?');
    await ui.type(KEYS.ctrlC);
    await until('Not deleted. Nothing was changed.');
    assert.equal(services.conversations.length, 2);
    assert.equal(controller.getSnapshot().phase, 'ready');
  });

  it('deletes every repository with /history delete all, naming each', async () => {
    const { ui, services, until } = await appWithConversations();
    await ui.submit('/history delete all');
    await until('Delete every stored conversation?');
    const frame = ui.frame();
    assert.match(frame, /This deletes 2 stored conversations, one per repository:/);
    assert.match(frame, /\/work\/project: 8 records/);
    assert.match(frame, /\/work\/other: 2 records/);
    await ui.type('y');
    await until('Stored conversations deleted: 8.0 KiB freed');
    assert.deepEqual(services.conversations, []);
  });

  it('says so when there is nothing to delete, without asking', async () => {
    const { ui, services, until } = await startApp();
    await ui.submit('/history delete');
    await until('Nothing was deleted.');
    assert.match(ui.frame(), /No conversation about \/work\/project is stored\. Nothing was deleted\./);
    assert.ok(!services.calls.some((c) => c.startsWith('deleteConversations')));
  });

  it('explains the usage for anything else', async () => {
    const { ui, until } = await appWithConversations();
    await ui.submit('/history remove');
    await until('Use /history to see what is stored');
    await ui.submit('/history delete everything');
    await until('or /history delete all.');
  });

  it('closes the chat session first, so it cannot write the conversation back', async () => {
    const services = new FakeServices();
    services.settings = { ...services.settings, mode: 'byok' };
    services.model = { ...services.model, keySource: 'config' };
    services.conversations = [stored('/work/project', 4, 'c')];
    const { ui, until } = await startApp(services);
    await ui.submit('/scan');
    await until('Enter  read it');
    await ui.type(KEYS.escape);
    await ui.submit('what is HK-0002?');
    await until('The flow starts at the request.');
    assert.equal(services.script.closed, 0);
    await ui.submit('/history delete');
    await until('Delete the stored conversation of this folder?');
    await ui.type('y');
    await until('Stored conversation deleted');
    assert.equal(services.script.closed, 1, 'the open chat session was closed before the files were deleted');
    const order = services.calls.filter((c) => c.startsWith('deleteConversations') || c.startsWith('storedConversations'));
    assert.deepEqual(order, ['storedConversations /work/project', 'deleteConversations 1']);
  });

  it('escapes hostile repository paths in the question and the result', async () => {
    const services = new FakeServices();
    services.conversations = [stored('/work/project', 1, 'd')];
    services.conversations[0] = { ...stored('/work/project', 1, 'd'), root: '/work/project' };
    const hostile = { ...stored('/work/x\u001b[2J\u202eevil', 1, 'e') };
    services.conversations.push(hostile);
    const { ui, until } = await startApp(services);
    await ui.submit('/history delete all');
    await until('Delete every stored conversation?');
    await ui.type('y');
    await until('Stored conversations deleted');
    const output = allOutput(ui.frames).replace(/\u001b\[[0-9;]*m/g, '');
    assert.ok(isDisplaySafe(output), 'no raw control or bidi characters reach the terminal');
    assert.match(output, /\\u\{202e\}evil/);
  });
});

describe('a scan the model starts', () => {
  async function chatApp(chatScan: { scanId: string; gate?: Promise<void>; fail?: boolean; diff?: DiffSummary }) {
    const services = new FakeServices();
    services.settings = { ...services.settings, mode: 'byok' };
    services.model = { ...services.model, keySource: 'config' };
    services.script.chatScan = chatScan;
    return startApp(services);
  }

  it('shows live progress on the tool line and in the status bar, then works with the new scan', async () => {
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const { ui, services, until } = await chatApp({ scanId: 's-chat-2', gate });
    await ui.submit('scan this folder and tell me what stands out');
    await until('parse 3/10');
    let frame = ui.frame();
    assert.match(frame, /… scan/, 'the tool in flight is listed');
    assert.match(frame, /parse 3\/10/);
    assert.match(frame, /· scanning/, 'the status bar shows the scan too');

    release();
    await until('Press Enter to read the 4 findings');
    await until('The flow starts at the request.');
    frame = ui.frame();
    assert.doesNotMatch(frame, /scanning: parse/);
    assert.ok(services.calls.includes('findings s-chat-2'), 'the findings of the new scan were loaded');

    await ui.submit('/findings');
    await until('4 findings in project, 3 to read first');
    await ui.type(KEYS.escape, 60);
    await ui.submit('/explain HK-0002');
    await until('Evidence chain of HK-0002');
    assert.ok(services.calls.includes('explain s-chat-2 HK-0002'), '/explain uses the scan the model made');

    await ui.submit('and what next?');
    await waitUntil(
      () => (ui.frame().match(/The flow starts at the request\./g) ?? []).length === 2,
      () => ui.frame(),
    );
    assert.equal(services.calls.filter((c) => c.startsWith('openChat')).length, 1, 'the conversation went on in the same session');
    assert.deepEqual(services.script.sent, ['scan this folder and tell me what stands out', 'and what next?']);
  });

  it('works with the findings a diff scan selected, as /scan --diff does', async () => {
    const diff: DiffSummary = { ...new FakeServices().diffSummary, base: 'origin/main' };
    const { ui, services, until } = await chatApp({ scanId: 's-chat-3', diff });
    await ui.submit('scan my change against origin/main');
    await until('The flow starts at the request.');
    await waitUntil(() => services.calls.some((c) => c.startsWith('findings s-chat-3')), () => ui.frame());
    assert.ok(services.calls.includes('findings s-chat-3 selected'), 'only the selected findings were asked for');
    assert.ok(!services.calls.includes('findings s-chat-3'), 'the whole tree was not asked for');
    await until('Diff scan: diff against origin/main');
    assert.match(
      ui.frame().replace(/\s+/g, ' '),
      /Diff scan: diff against origin\/main \(merge base aaaaaaaaaaaa\): 2 changed files; 1 finding\(s\) selected, 1 new\. \/findings lists the selected findings\./,
      'the app says what the diff scan selected (the line may wrap)',
    );
  });

  it('puts the status bar back when the scan did not finish', async () => {
    const { ui, until } = await chatApp({ scanId: 'unused', fail: true });
    await ui.submit('scan it');
    await until('The flow starts at the request.');
    const frame = ui.frame();
    assert.match(frame, /no scan yet/);
    assert.doesNotMatch(frame, /scanning: parse/);
    assert.match(frame, /scan: the scan could not run/);
  });

  it('keeps the status of an earlier scan when a later chat scan fails', async () => {
    const { ui, services, until } = await chatApp({ scanId: 'unused', fail: true });
    services.script.chatScan = undefined;
    await ui.submit('/scan');
    await until('Enter  read it');
    await ui.type(KEYS.escape);
    services.script.chatScan = { scanId: 'unused', fail: true };
    await ui.submit('scan again');
    await until('scan: the scan could not run');
    await until('The flow starts at the request.');
    assert.match(ui.frame(), /· 4 findings/);
  });
});

describe('the re-scan after an applied fix', () => {
  it('shows its progress while it runs', async () => {
    const services = new FakeServices();
    services.settings = { ...services.settings, mode: 'byok' };
    services.model = { ...services.model, keySource: 'config' };
    let release: () => void = () => undefined;
    services.script.applyGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const { ui, until } = await startApp(services);
    await ui.submit('/scan');
    await until('Scan s-fake-1');
    await ui.submit('/fix HK-0002');
    await until('Apply this change to your files?');
    await ui.type('y');
    await until('Applying the change, then re-scanning: parse 2/8');
    release();
    await until('The re-scan no longer reports HK-0002');
    assert.doesNotMatch(ui.frame(), /re-scanning: parse/);
  });
});
