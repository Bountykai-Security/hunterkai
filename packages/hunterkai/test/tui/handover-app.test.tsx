/** Handing findings to a coding agent from the app, and what is left afterwards. */

import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { FIRST_PROMPT } from '../../src/handover/index.js';
import { AppController } from '../../src/tui/app-controller.js';
import { App } from '../../src/tui/app.js';
import { ComparisonScreen } from '../../src/tui/handover-screens.js';
import type { Finding } from '../../src/types.js';
import { finding, occurrence, place } from '../handover/support/handover-fakes.js';
import { FakeServices, KEYS, NO_MODEL_FEATURES, openScreen, settle, waitUntil } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];
afterEach(() => {
  for (const screen of opened.splice(0)) screen.unmount();
});

async function startApp(services = new FakeServices(), columns = 100, rows = 40) {
  const controller = new AppController(services, { version: '0.1.0', features: NO_MODEL_FEATURES, exitWindowMs: 300 });
  const ui = renderForTest(<App controller={controller} services={services} />, columns, rows);
  opened.push(ui);
  await controller.start();
  await settle();
  const until = (text: string | RegExp): Promise<void> =>
    waitUntil(
      () => (typeof text === 'string' ? ui.frame().includes(text) : text.test(ui.frame())),
      () => ui.frame(),
    );
  /** What is on the screen below the transcript, its rows joined. */
  const screen = (): string => openScreen(ui.frame()).replace(/\s*│\n?\s*│?\s*/g, ' ').replace(/\s+/g, ' ');
  const said = (): string => controller.getSnapshot().entries.map((entry) => ('text' in entry ? entry.text : '')).join('\n');
  return { ui, controller, services, until, screen, said };
}

/** Start the app and scan, until the results are open. */
async function atResults(services?: FakeServices, columns?: number, rows?: number) {
  const app = await startApp(services, columns, rows);
  await app.ui.submit('');
  await app.until(/Enter +read it/);
  return app;
}

/** Finding `n` of a rule that is held for review. */
const held = (n: number, more: Partial<Finding> = {}): Finding => finding(n, [], { tier: 'plausible', blocking_cause: 'held-rule', location: place(`app/held_${n}.py`, n), ...more });
const GO_ALONG = /Findings of rules that are held for review follow in a part of their own, as many as there is room for\. Most of them are likely to be false alarms\./;

describe('handing findings over', () => {
  it('goes from the results to the agent and to what is left, with one yes', async () => {
    const services = new FakeServices();
    const all = services.findingList;
    services.findingsAfter = all.filter((f) => f.id !== 'HK-0002');
    const { ui, until, screen, said } = await atResults(services);
    await ui.type('a');
    await until('to your coding agent');
    assert.match(screen(), /Give 3 findings to your coding agent .* 1\. Claude Code: start it here with these findings 2\. Codex: start it here with these findings 3\. No agent now: only write the file 4\. Back/);
    assert.match(screen(), /Nothing is written or started before you say yes\./);
    assert.match(screen(), /Not found on this computer: Cursor\./);
    assert.match(screen(), /Enter choose ↑↓ move Esc back/);

    await ui.type(KEYS.enter);
    await until('Go on?');
    assert.match(screen(), /Give 3 findings to Claude Code\? HunterKai writes \/work\/project\/hunterkai-fixes\.md: 3 findings \(3 in all\) with lines of your code\. Secrets that it recognised are masked\./);
    assert.match(screen(), /Then it starts Claude Code here \(\/usr\/local\/bin\/claude\), which works through the file, can change your code, and sends what it reads to its own provider\./);
    assert.match(screen(), /y write the file and start Claude Code n go back/);
    assert.deepEqual(services.calls.filter((c) => /^(write|start)/.test(c)), [], 'nothing before the yes');

    await ui.type('y');
    await until('no longer found');
    assert.deepEqual(services.calls.filter((c) => /^(prepare|write|readyAgent|start|compare)/.test(c)), [
      'prepareHandover /work/project all',
      'write HK-0002,HK-0003,HK-0001',
      'readyAgent /work/project claude-code',
      'start claude-code',
      'compare with this hand-over',
    ]);
    assert.match(said(), /Wrote \/work\/project\/hunterkai-fixes\.md: 3 findings \(3 in all\)\. Do not commit it: it lists weaknesses of your code\./);
    assert.match(said(), /a notice about this session\nStarting Claude Code\. HunterKai goes on here when you leave it\.\nClaude Code has ended\./);
    assert.match(screen(), /^ \/\/\/ Of 3 findings, 1 is no longer found and 2 are still found\. \/\/\/ Still found/);
    assert.match(screen(), /Still found \(2\) CRITICAL Command injection: .*? MEDIUM Weak hash used for a security purpose app\/auth\.py:12 (?:· )?HK-0001/);
    assert.match(screen(), /No longer found \(1\) CRITICAL SQL injection: request data reaches a query app\/db\.py:31/);
    assert.match(screen(), /It does not prove that the weakness is gone: read the change\./);
    assert.match(screen(), /Enter read what is left a hand over again s scan again Esc close/);

    // The list is that of the scan after the agent, and leads back to what changed.
    await ui.type(KEYS.enter);
    await until('Enter  read it');
    assert.doesNotMatch(screen(), /SQL injection/);
    assert.match(screen(), /Note: Compared with the findings that were handed over: of 3 findings, 1 is no longer found and 2 are still found\./);
    await ui.type('c');
    await until('No longer found (1)');
    assert.match(screen(), /a give the 2 to read first to your coding agent s scan again Esc back to the list/);
    await ui.type(KEYS.escape, 60);
    await until('Enter  read it');
    await ui.type(KEYS.escape, 60);
    await until('Press Enter to read the 3 findings');
  });

  it('writes and starts nothing after a no, and goes back to where it was', async () => {
    const { ui, services, until, screen } = await atResults();
    await ui.type(KEYS.down);
    await ui.type(KEYS.enter);
    await until('What is wrong');
    const page = screen();
    await ui.type('a');
    await until('Give the finding to your coding agent');
    await ui.type(KEYS.escape, 60);
    await until('What is wrong');
    assert.equal(screen(), page, 'Esc leads back to the page of the same finding');
    await ui.type('a');
    await until('Give the finding to your coding agent');
    await ui.type('2');
    await until('Go on?');
    assert.match(screen(), /Give 1 finding to Codex\?/);
    await ui.type('n');
    await until('What is wrong');
    assert.equal(screen(), page);
    assert.ok(!services.calls.some((c) => /^(write|start|trust)/.test(c)), services.calls.join('\n'));
    await ui.type(KEYS.escape, 60);
    await until('Enter  read it');
    await ui.type('a');
    await until('to your coding agent');
    await ui.type('4');
    await until('Enter  read it');
  });

  it('asks whether the code is trusted before an agent works in it, and scans again as trusted', async () => {
    const services = new FakeServices();
    services.handover = { ...services.handover, needsTrust: true };
    const { ui, until, screen, said, controller } = await atResults(services);
    await ui.type('a');
    await until('to your coding agent');
    await ui.type(KEYS.enter);
    await until('Do you trust it?');
    assert.match(screen(), /Claude Code works in \/work\/project: it reads the code, can change it, and can run its programs, for example its tests\./);
    await ui.type('n');
    await until('Enter  read it');
    assert.ok(!services.calls.some((c) => c.startsWith('trustFolder') || c.startsWith('prepareHandover')));

    await ui.type('a');
    await until('to your coding agent');
    await ui.type(KEYS.enter);
    await until('Do you trust it?');
    await ui.type('y');
    await until('Go on?');
    assert.ok(services.calls.includes('trustFolder /work/project'));
    assert.match(said(), /This folder is marked as trusted\. \/setup changes that\.\nA new scan is needed: the last scan did not trust this folder\./);
    assert.equal(controller.getSnapshot().status.trusted, true);
    await ui.type('n');
    await until('Enter  read it');
    assert.match(ui.frame(), /project · trusted/);
  });

  it('asks for the trust again after /audit, whatever the person said before', async () => {
    for (const saidBefore of ['when an agent was to start', 'in the setup'] as const) {
      const services = new FakeServices();
      services.handover = { ...services.handover, needsTrust: true };
      const { ui, controller, until, screen } = await atResults(services);
      const chooseAgent = async (): Promise<void> => {
        await ui.type('a');
        await until('to your coding agent');
        await ui.type(KEYS.enter);
      };
      if (saidBefore === 'in the setup') {
        await ui.type(KEYS.escape, 60);
        await controller.finishSetup({ root: '/work/project', trustFolder: true, mode: 'offline', budgetUsd: 10 }, false);
        services.repo = { ...services.repo, trusted: true };
        services.handover = { ...services.handover, needsTrust: false };
      } else {
        await chooseAgent();
        await until('Do you trust it?');
        await ui.type('y');
        await until('Go on?');
        await ui.type('n');
        await until('Enter  read it');
        await ui.type(KEYS.escape, 60);
      }
      await ui.submit('/audit');
      await until('Enter  read it');
      const before = services.calls.length;
      await chooseAgent();
      await until('Do you trust it?');
      assert.match(screen(), /Do you trust the code in this folder\? Claude Code works in \/work\/project/);
      await ui.type('n');
      await until('Enter  read it');
      assert.deepEqual(services.calls.slice(before), ['handoverChoices /work/project'], `${saidBefore}: nothing is prepared or started after a no`);
    }
  });

  it('writes only the file, says what to tell the agent, and waits for it', async () => {
    const { ui, services, until, screen, said } = await atResults();
    await ui.type('w');
    await until('Write the file for your agent?');
    assert.match(screen(), /Your agent works through that file\. Do not commit it: it lists weaknesses of your code\. Go on\? y write the file n go back/);
    await ui.type('y');
    await until('when your agent is done');
    assert.ok(said().includes(`Next: open your coding agent in /work/project and tell it: ${FIRST_PROMPT}`), said());
    assert.match(said(), /Come back here when it is done: HunterKai then scans again and shows what is left\./);
    assert.ok(!services.calls.some((c) => c.startsWith('start')));
    // Nothing changed meanwhile: everything is still found.
    await ui.submit('');
    await until('still found');
    assert.match(screen(), /All 3 findings are still found\./);
    await ui.type(KEYS.escape, 60);
    await until('Press Enter to read the 4 findings');
  });

  it('says how to start the agent by hand when it cannot be started', async () => {
    const services = new FakeServices();
    services.agentWork = async () => {
      throw new Error('the program is gone');
    };
    const { ui, until, said } = await atResults(services);
    await ui.type('a');
    await until('to your coding agent');
    await ui.type(KEYS.enter);
    await until('Go on?');
    await ui.type('y');
    await until('when your agent is done');
    assert.match(said(), /Claude Code could not be started: the program is gone\nTo start it yourself, open \/work\/project and run claude\nCome back here/);
  });

  it('shows what was said while the agent had the terminal, and how the agent ended', async () => {
    const services = new FakeServices();
    services.agentWork = async () => {
      services.notice('something the engine said');
      return 3;
    };
    const { ui, until, said } = await atResults(services);
    await ui.type('a');
    await until('to your coding agent');
    await ui.type(KEYS.enter);
    await until('Go on?');
    await ui.type('y');
    await until('still found');
    assert.match(said(), /Starting Claude Code\..*\nsomething the engine said\nClaude Code has ended with status 3\./);
    assert.match(ui.frame(), /something the engine said/);
  });

  it('offers only the file where no agent can be started, and says why', async () => {
    const services = new FakeServices();
    services.handover = { ...services.handover, agents: [], refusal: 'an agent needs a terminal' };
    const { ui, until, screen } = await atResults(services);
    await ui.type('a');
    await until('to your coding agent');
    assert.match(screen(), /1\. Write the file for your agent 2\. Back HunterKai cannot start an agent here: an agent needs a terminal\./);
  });

  it('hands over what the list was searched for, and never a closed finding', async () => {
    const services = new FakeServices();
    services.findingList = services.findingList.map((f) => (f.id === 'HK-0003' ? { ...f, disposition: 'human_dismissed' } : f));
    const { ui, until, screen } = await atResults(services);
    await ui.type('f');
    await ui.type('injection');
    await ui.type(KEYS.enter);
    await until('Find: injection');
    await ui.type('w');
    await until('Go on?');
    assert.match(screen(), /hunterkai-fixes\.md: 1 finding \(/);
    assert.ok(services.calls.includes('prepareHandover /work/project hk1-000000000000000000000002'));
    await ui.type('n');
    await until('Find: injection');
  });

  it('hands over only what a scan of a change listed, not the other findings of the folder', async () => {
    const services = new FakeServices();
    const every = services.findingList;
    services.findings = async (scanId, selected) => {
      services.calls.push(`findings ${scanId}`);
      const findings = selected === true ? every.filter((f) => f.id === 'HK-0002') : every;
      return { findings, total: findings.length };
    };
    const { ui, until, screen } = await startApp(services);
    await ui.submit('/scan --diff origin/main');
    await until('a  give it to your coding agent');
    await ui.type('w');
    await until('Go on?');
    assert.match(screen(), /hunterkai-fixes\.md: 1 finding \(/);
    await ui.type('y');
    await until('when your agent is done');
    assert.deepEqual(services.calls.filter((c) => /^(prepare|write)/.test(c)), ['prepareHandover /work/project hk1-000000000000000000000002', 'write HK-0002']);
  });

  it('does not hand over what the person dismissed, also where scans ignore the dismissal', async () => {
    const services = new FakeServices();
    const { ui, until, screen } = await atResults(services);
    await ui.type('d');
    await until('Why is this finding harmless?');
    await ui.type('the value is a number');
    await ui.type(KEYS.enter);
    await until('Dismiss this finding?');
    await ui.type('y');
    await until('Do you trust it?');
    await ui.type('n');
    await until('4 findings in project, 2 to read first');
    assert.match(screen(), /a give the first 2 to your coding agent/);
    await ui.type('w');
    await until('Go on?');
    assert.match(screen(), /hunterkai-fixes\.md: 2 findings \(/);
    await ui.type('y');
    await until('when your agent is done');
    assert.ok(services.calls.includes('write HK-0003,HK-0001'), services.calls.join('\n'));
  });

  it('goes on with the new scan when the finding was fixed by hand meanwhile', async () => {
    const services = new FakeServices();
    const { ui, until, screen, said, controller } = await atResults(services);
    await ui.type(KEYS.down);
    await ui.type(KEYS.enter);
    await until('What is wrong');
    assert.match(screen(), /HK-0003/);
    services.findingList = services.findingList.filter((f) => f.id !== 'HK-0003');
    services.scanIsOld = '1 file changed since the last scan (src/run.js)';
    await ui.type('w');
    await until('3 findings in project, 2 to read first');
    assert.match(
      said(),
      /A new scan is needed: 1 file changed since the last scan \(src\/run\.js\)\.\nHK-0003 \(Command injection: request data reaches a shell, src\/run\.js:9\) is not handed over: it is not found any more\. That alone does not prove that it is fixed, so read the change\.$/,
    );
    assert.equal(controller.getSnapshot().status.scan.state, 'done');
    assert.ok(!services.calls.some((c) => c.startsWith('write')));
    // The results are those of the new scan, and the next finding can be given away.
    await ui.type('w');
    await until('Go on?');
    assert.match(screen(), /hunterkai-fixes\.md: 2 findings \(/);
  });

  it('hands over the others when one of several is gone, and says which one is not in the file', async () => {
    const services = new FakeServices();
    const { ui, until, screen, said } = await atResults(services);
    await ui.type('f');
    await ui.type('injection');
    await ui.type(KEYS.enter);
    await until('Find: injection');
    services.findingList = services.findingList.filter((f) => f.id !== 'HK-0003');
    services.scanIsOld = '1 file changed since the last scan (src/run.js)';
    await ui.type('w');
    await until('Go on?');
    assert.match(screen(), /hunterkai-fixes\.md: 1 finding \(.* Not all of the findings you chose are in it: one is not found any more\./);
    assert.match(said(), /HK-0003 \(Command injection: .*?\) is not handed over: it is not found any more\./);
    await ui.type('y');
    await until('when your agent is done');
    assert.ok(services.calls.includes('write HK-0002'), services.calls.join('\n'));
  });

  it('warns of a findings file that HunterKai did not write as it is, before and after a no', async () => {
    const services = new FakeServices();
    const { ui, until, screen, said } = await atResults(services);
    await ui.type('w');
    await until('Go on?');
    assert.match(screen(), /HunterKai writes \/work\/project\/hunterkai-fixes\.md: /);
    await ui.type('n');
    await until('Enter  read it');
    assert.doesNotMatch(said(), /no record/);

    services.handover = { ...services.handover, standing: 'unknown' };
    await ui.type('w');
    await until('Go on?');
    assert.match(screen(), /HunterKai replaces \/work\/project\/hunterkai-fixes\.md: 3 findings .* There is such a file already\. HunterKai has no record of writing it as it is, so it may have come with the project\./);
    await ui.type('n');
    await until('Enter  read it');
    assert.match(said(), /HunterKai has no record of writing \/work\/project\/hunterkai-fixes\.md as it is\. It may have come with the project: do not give it to an agent\./);

    services.handover = { ...services.handover, standing: 'last-file' };
    await ui.type('w');
    await until('Go on?');
    assert.match(screen(), /HunterKai replaces \/work\/project\/hunterkai-fixes\.md, which it wrote before: 3 findings /);
    assert.doesNotMatch(screen(), /no record/);
    await ui.type('n');
    await until('Enter  read it');
  });

  it('hands over the findings HunterKai is less sure of when there are no others, and says what they are', async () => {
    const services = new FakeServices();
    services.findingList = services.findingList.map((f) => ({ ...f, disposition: 'open' as const, tier: 'plausible' as const, blocking_cause: 'unknown-callee' as const }));
    const all = services.findingList.map((f) => f.occurrence_id);
    const { ui, until, screen } = await atResults(services);
    assert.match(screen(), /none to read first: HunterKai is less sure of them\./);
    await ui.type('a');
    await until(`Give ${all.length} findings to your coding agent`);
    assert.match(screen(), /HunterKai is less sure of these findings, so they can well be false alarms\. The file asks your agent to check each of them before it changes anything\./);
    await ui.type('2');
    await until('Go on?');
    const prepared = services.calls.find((call) => call.startsWith('prepareHandover')) ?? '';
    for (const id of all) assert.ok(prepared.includes(id), prepared);
    await ui.type('n');
    await until('Enter  read it');
    await ui.type(KEYS.enter);
    await ui.type('a');
    await until('Give the finding to your coding agent');
    assert.match(screen(), /1\. Claude Code: start it here with this finding 2\./);
    assert.match(screen(), /less sure of this finding, so it can well be a false alarm\. The file asks your agent to check it before it changes anything\./);
  });

  it('announces what it hands over when findings of held rules go along, and asks about the same number', async () => {
    const some = [held(11), held(12), held(13)];
    const services = new FakeServices();
    services.findingList = [...services.findingList, ...some];
    const { ui, until, screen } = await atResults(services);
    await ui.type('a');
    await until('Give 3 findings to your coding agent');
    assert.match(screen(), GO_ALONG);
    await ui.type(KEYS.enter);
    await until('Go on?');
    assert.match(screen(), /Give 3 findings to Claude Code\? HunterKai writes [^:]*: 6 findings \(6 in all\)/);
    await ui.type('n');
    await until('Enter  read it');

    // Without others, the file is about them and says so: they are not named as if a person had chosen each.
    services.findingList = some;
    await ui.type('s');
    await until(/none to read first/);
    assert.match(screen(), /a give findings to your coding agent/);
    await ui.type('a');
    await until('Give findings to your coding agent');
    assert.match(screen(), /HunterKai is less sure of these findings, so they can well be false alarms\. The file asks your agent to check each of them before it changes anything\. It holds as many of them as there is room for; `hunterkai scan --show plausible` lists all of them\./);
    assert.doesNotMatch(screen(), /in a part of their own/);
    services.findingsAfter = some.slice(1);
    await ui.type(KEYS.enter);
    await until('Go on?');
    assert.match(screen(), /Give 3 findings to Claude Code\?/);
    await ui.type('y');
    await until('no longer found');
    assert.deepEqual(services.calls.filter((c) => c.startsWith('prepareHandover')), Array.from({ length: 2 }, () => 'prepareHandover /work/project all'));
    assert.match(screen(), /Of 3 findings, 1 is no longer found and 2 are still found\. HunterKai is less sure of 2 that are still found, so leaving them is no failure\./);
  });

  it('promises no number and no next ones when there are only findings of held rules, however many', async () => {
    const services = new FakeServices();
    services.findingList = Array.from({ length: 45 }, (_, i) => held(i + 1));
    const { ui, until, screen } = await atResults(services);
    await ui.type('a');
    await until('Give findings to your coding agent');
    assert.doesNotMatch(screen(), /at most 30|Hand over again|Give \d+ findings/);
    await ui.type(KEYS.escape, 60);
    await until('Enter  read it');
  });

  it('puts those of held rules into their part beside undecided ones too, and the ones left alone are no reason to go on', async () => {
    const services = new FakeServices();
    const undecided = finding(1, [], { tier: 'plausible', blocking_cause: 'unknown-callee' });
    services.findingList = [undecided, held(2), held(3)];
    services.findingsAfter = [held(2), held(3)];
    const { ui, until, screen, said } = await atResults(services);
    assert.match(screen(), /a give 1 of them to your coding agent/);
    await ui.type('a');
    await until('Give the finding to your coding agent');
    assert.match(screen(), GO_ALONG);
    await ui.type(KEYS.enter);
    await until('Go on?');
    assert.match(screen(), /Give 1 finding to Claude Code\?/);
    await ui.type('y');
    await until('no longer found');
    assert.ok(services.calls.includes(`prepareHandover /work/project ${[1, 2, 3].map(occurrence).join(',')}`), services.calls.join('\n'));
    assert.match(screen(), /Of 3 findings, 1 is no longer found and 2 are still found\. HunterKai is less sure of 2 that are still found, so leaving them is no failure\./);
    assert.doesNotMatch(screen(), /hand over again/);
    assert.doesNotMatch(`${said()} ${screen()}`, /handed over again/);

    // One that a person chose is a task, whatever its rule is.
    await ui.type(KEYS.enter);
    await until('Enter  read it');
    await ui.type(KEYS.enter);
    await until('What is wrong');
    await ui.type('a');
    await until('Give the finding to your coding agent');
    assert.doesNotMatch(screen(), GO_ALONG);
    services.findingsAfter = undefined;
    await ui.type(KEYS.enter);
    await until('Go on?');
    await ui.type('y');
    await until('hand over again');
    assert.doesNotMatch(screen(), /no failure/);
  });

  it('puts those of held rules into their part after a scan of a change too, and only the ones it listed', async () => {
    for (const [selected, title, words] of [
      [[2, 11, 12], 'Give the finding to your coding agent', /in a part of their own/],
      [[11, 12], 'Give findings to your coding agent', /It holds as many of them as there is room for/],
    ] as const) {
      const services = new FakeServices();
      const every = [...services.findingList, held(11), held(12), held(13)];
      services.findingList = every;
      services.findings = async (_scanId, listed) => {
        const findings = listed === true ? every.filter((f) => selected.some((n) => f.occurrence_id === occurrence(n))) : every;
        return { findings, total: findings.length };
      };
      const { ui, until, screen } = await startApp(services);
      await ui.submit('/scan --diff origin/main');
      await until('Enter  read it');
      await ui.type('a');
      await until(title);
      assert.match(screen(), words);
      await ui.type(KEYS.enter);
      await until('Go on?');
      await ui.type('y');
      await until('still found');
      assert.ok(services.calls.includes(`prepareHandover /work/project ${selected.map(occurrence).join(',')}`), services.calls.join('\n'));
      assert.match(screen(), /HunterKai is less sure of 2 that are still found, so leaving them is no failure\./);
    }
  });

  it('says what else stands there when nothing is left to hand over', async () => {
    for (const [standing, text] of [
      ['last-file', /hunterkai-fixes\.md from an earlier hand-over is still there\. Delete it when you do not need it any more\./],
      ['unknown', /do not give it to an agent/],
    ] as const) {
      const services = new FakeServices();
      services.handover = { ...services.handover, standing };
      const { ui, until, said } = await atResults(services);
      services.findingList = [];
      services.scanIsOld = 'the code changed since the last scan';
      await ui.type('w');
      await until('There is no finding to hand over any more.');
      assert.match(said(), text);
      assert.ok(!services.calls.some((c) => c.startsWith('write')));
    }
  });

  it('says that a count is a lower bound when the scan has more findings than HunterKai reads', async () => {
    const services = new FakeServices();
    services.handoverComplete = false;
    const { ui, until, screen } = await atResults(services);
    await ui.type(KEYS.enter);
    await until('What is wrong');
    await ui.type('w');
    await until('Go on?');
    assert.match(screen(), /At least 2 more findings are not in the file\. HunterKai chooses from the first 5,000 findings of a scan, and this one has more\./);
  });

  it('stops the scan in between with Esc, and changes nothing', async () => {
    const services = new FakeServices();
    const { ui, until, said } = await atResults(services);
    services.scanIsOld = 'the code changed since the last scan';
    services.scanGate = new Promise(() => undefined);
    await ui.type('w');
    await until('2 of 4');
    assert.match(said(), /A new scan is needed: the code changed since the last scan\./);
    await ui.type(KEYS.escape, 60);
    await until('Stopped. Nothing was written and nothing was started.');
    await until('Press Enter to read the 4 findings');
  });
});

describe('the page of a comparison', () => {
  it('names the key that scrolls whenever there is more below, and only then', () => {
    const nothing = (): void => undefined;
    const actions = { close: nothing, readFindings: nothing, handOver: nothing, scanAgain: nothing, command: nothing };
    for (const [columns, height] of [[80, 23], [120, 39], [60, 15]] as const) {
      for (let count = 1; count <= height; count += 1) {
        const lines = Array.from({ length: count }, (_, i) => ({ tone: 'text' as const, text: `line ${i + 1}.` }));
        const view = { summary: 'Of 3 findings, 1 is no longer found and 2 are still found.', lines, open: 2, lessSure: 0, fromList: true };
        const ui = renderForTest(<ComparisonScreen view={view} columns={columns} height={height} actions={actions} />, columns, height + 1);
        opened.push(ui);
        const frame = ui.frame();
        assert.equal(/↑↓ +scroll/.test(frame), !frame.includes(`line ${count}.`), `${count} lines at ${columns}x${height}:\n${frame}`);
        assert.equal(frame.includes('↓ more: rows 1-'), !frame.includes(`line ${count}.`), frame);
        assert.ok(frame.split('\n').length <= height, frame);
      }
    }
  });
});

describe('the command /handover', () => {
  it('takes a finding, an agent, the file, or a check', async () => {
    const services = new FakeServices();
    const { ui, until, said, controller } = await atResults(services);
    await ui.type(KEYS.escape, 60);
    await until('Press Enter to read');
    for (const [typed, prepared] of [
      ['/handover hk-0002', undefined],
      ['/handoff codex', 'all'],
      ['/handover file', 'all'],
    ] as const) {
      const before = services.calls.length;
      await ui.submit(typed);
      await until(prepared === undefined ? 'Give the finding to your coding agent' : 'Go on?');
      if (prepared !== undefined) assert.ok(services.calls.slice(before).includes(`prepareHandover /work/project ${prepared}`));
      await ui.type(prepared === undefined ? KEYS.escape : 'n', 60);
      await until('Enter  read it');
      await ui.type(KEYS.escape, 60);
      await until('Press Enter to read');
    }
    await ui.submit('/handover cursor');
    await until('cursor was not found on this computer. /handover file writes the file for any agent.');
    await ui.submit('/handover HK-0999');
    await until('HK-0999 is not in the list of the last scan');
    await ui.submit('/handover something else');
    await until('Use /handover to choose an agent');
    services.compareHandover = async () => {
      throw new Error('HunterKai wrote no findings file for this folder yet');
    };
    await ui.submit('/handover check');
    await until('HunterKai could not compare: HunterKai wrote no findings file');
    assert.equal(controller.getSnapshot().overlay, undefined);
    assert.doesNotMatch(said(), /hk1-/);
  });

  it('needs a scan first, and says when there is nothing to hand over', async () => {
    const services = new FakeServices();
    services.findingList = [];
    const { ui, until } = await startApp(services);
    await ui.submit('/handover');
    await until('There are no results yet');
    await ui.submit('');
    await until('This scan has no findings.');
    await ui.type(KEYS.escape, 60);
    await ui.submit('/handover');
    await until('There is no finding to hand over. That does not mean that the code is secure.');
  });
});

for (const [columns, rows] of [
  [60, 16],
  [50, 12],
  [44, 14],
] as const) {
  it(`shows every row of a question before a yes counts, in a window of ${columns}x${rows}`, async () => {
    const services = new FakeServices();
    const program = '/opt/packages/developer-tools/node/versions/current/bin/claude';
    services.handover = {
      ...services.handover,
      agents: [{ host: 'claude-code', label: 'Claude Code', program, byHand: 'by hand' }],
      needsTrust: true,
      file: '/work/project/hunterkai-fixes.md',
    };
    const { ui, until, said } = await atResults(services, columns, rows);
    /** What is said about the question that is on the screen now, without the keys. */
    const page = (): string[] => {
      const lines = openScreen(ui.frame()).split('\n');
      assert.ok(lines.length < rows, `${lines.length} of ${rows} rows:\n${ui.frame()}`);
      return lines.slice(1, lines.findIndex((line) => /^│ (?:rows \d|Read to the last row|Do you trust it|Go on)/.test(line))).map((line) => line.replace(/^│ | *│$/g, ''));
    };
    let done: string[] = [];
    let scrolled = 0;
    /** Read a question from its first row to its last, and say yes. */
    const readAndAgree = async (question: string, words: readonly string[]): Promise<void> => {
      await until(question);
      await settle();
      const shown = page();
      if (/rows 1-\d+ of/.test(ui.frame())) {
        scrolled += 1;
        await ui.type('y');
        await until('Read to the last row first: ↓ PgDn');
        assert.deepEqual(services.calls.filter((c) => /^(trustFolder|prepare|write|start)/.test(c)), done, 'the yes came too early');
        for (let i = 0; i < 60 && !/rows \d+-(\d+) of \1 /.test(ui.frame()); i++) {
          await ui.type(KEYS.down, 20);
          for (const row of page()) if (!shown.includes(row)) shown.push(row);
        }
      }
      const read = shown.join(' ').replace(/\s+/g, ' ');
      for (const part of words) assert.ok(read.includes(part), `${part}\n\n${read}`);
      await ui.type('y');
    };
    await ui.type('a');
    await until('Claude Code: start it here');
    await ui.type(KEYS.enter);
    await readAndAgree('Do you trust it?', ['Do you trust the code in this folder?', 'Claude Code works in /work/project: it reads the code, can change it, and can run its programs', 'findings that somebody dismissed.']);
    done = ['trustFolder /work/project', 'prepareHandover /work/project all'];
    await readAndAgree('Go on?', ['HunterKai writes /work/project/hunterkai-fixes.md: 3 findings', 'sends what it reads to its own provider.', 'HunterKai scans again and shows what is left.']);
    await until('Claude Code has ended');
    assert.ok(services.calls.includes('start claude-code'));
    assert.match(said(), /This folder is marked as trusted/);
    assert.ok(scrolled > 0, 'a window in which no question scrolls tests nothing');
  });
}

for (const [columns, rows] of [
  [120, 40],
  [80, 24],
  [60, 16],
] as const) {
  it(`fits a window of ${columns}x${rows}, with the way back on every screen`, async () => {
    const services = new FakeServices();
    services.findingsAfter = services.findingList.filter((f) => f.id === 'HK-0001');
    services.unfinishedAfter = ['app/broken.py'];
    const { ui, until, screen } = await atResults(services, columns, rows);
    const fits = (): void => {
      const frame = ui.frame();
      const from = frame.slice(0, frame.lastIndexOf('╭')).split('\n').length - 1;
      const height = frame.split('\n').length - from;
      assert.ok(height < rows, `${height} of ${rows} rows:\n${frame}`);
      for (const row of frame.split('\n')) assert.ok([...row].length <= columns, row);
    };
    await ui.type('a');
    await until('to your coding agent');
    fits();
    assert.match(screen(), /Esc back/);
    await ui.type(KEYS.enter);
    await until('Go on?');
    fits();
    assert.match(screen(), /y write the file and start Claude Code(?: ·)? n go back/);
    if (rows < 24) {
      await settle();
      await ui.type(KEYS.pageDown, 60);
      await until(/rows \d+-(\d+) of \1 /);
      fits();
    }
    await ui.type('y');
    await until('no longer found');
    fits();
    assert.match(screen(), /Of 3 findings, 2 are no longer found and 1 is still found\./);
    assert.match(screen(), /could not read all of app\/broken\.py this time/);
    assert.match(screen(), /Esc close/);
    for (let i = 0; i < 40; i++) await ui.type(KEYS.down, 5);
    await settle();
    fits();
    assert.match(screen(), /read the change/);
  });
}
