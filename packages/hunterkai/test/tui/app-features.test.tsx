/**
 * The app with its optional features off and on. Off is tested against the real services and the
 * mock engine process, with a key, a model and a model mode already configured: whatever is typed,
 * no request leaves the app and every offline command still works.
 */

import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { afterEach, describe, it } from 'node:test';

import { KEY_ENV_VARS } from '../../src/byok/keys.js';
import type { FetchFn } from '../../src/byok/provider.js';
import { commandContext } from '../../src/commands/context.js';
import type { AppFeatures } from '../../src/features.js';
import type { CliIo } from '../../src/io.js';
import type { AppMode } from '../../src/onboarding/app-settings.js';
import { App } from '../../src/tui/app.js';
import { AppController } from '../../src/tui/app-controller.js';
import { engineServices } from '../../src/tui/engine-services.js';
import type { AppServices } from '../../src/tui/services.js';
import { EVERY_FEATURE, FakeServices, KEYS, NO_MODEL_FEATURES, allOutput, settle, waitUntil } from '../support/app-fakes.js';
import { sampleRepo, tempDir, testHome, writeMockEngine } from '../support/helpers.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const opened: Array<{ ui: Rendered; controller: AppController }> = [];
const realFetch = globalThis.fetch;

afterEach(async () => {
  globalThis.fetch = realFetch;
  for (const { ui, controller } of opened.splice(0)) {
    ui.unmount();
    await controller.close();
  }
});

async function open(services: AppServices, features: AppFeatures) {
  const controller = new AppController(services, { version: '0.1.0', features, exitWindowMs: 300 });
  const ui = renderForTest(<App controller={controller} services={services} />, 200, 60);
  opened.push({ ui, controller });
  await controller.start();
  await settle();
  const until = (text: string | RegExp) =>
    waitUntil(
      () => (typeof text === 'string' ? ui.frame().includes(text) : text.test(ui.frame())),
      () => ui.frame(),
    );
  /** Submit a line and wait until it was answered in the transcript with `text`, and nothing runs. */
  const ask = async (line: string, text: string | RegExp) => {
    const before = controller.getSnapshot().entries.length;
    const answered = () =>
      controller
        .getSnapshot()
        .entries.slice(before)
        .some((entry) => (typeof text === 'string' ? JSON.stringify(entry).includes(text) : text.test(JSON.stringify(entry))));
    await ui.submit(line);
    await waitUntil(() => answered() && controller.getSnapshot().busy === undefined, () => ui.frame());
  };
  return { ui, controller, until, ask };
}

/** The real services over a mock engine, with everything a model call would need in place. */
function configuredServices(mode: AppMode, features: AppFeatures) {
  const requests: string[] = [];
  const fetch: FetchFn = async (input) => {
    requests.push(String(input));
    return new Response('{}', { status: 401 });
  };
  // The app and everything under it takes its fetch from the context; the global one is watched too.
  globalThis.fetch = fetch as typeof globalThis.fetch;
  const home = testHome(writeMockEngine(tempDir('hunterkai-features-')), {
    byok: mode === 'local' ? { provider: 'openai', base_url: 'http://localhost:11434/v1', model: 'local-model' } : { provider: 'anthropic', model: 'claude-opus-5-5' },
  });
  const settingsFile = path.join(home.configDir, 'app.json');
  writeFileSync(settingsFile, JSON.stringify({ version: 1, setup_revision: 1, mode, budget_usd: 10 }));
  const io: CliIo = {
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    env: { ...home.env, [KEY_ENV_VARS.anthropic]: 'sk-ant-api03-app-features-test-key-0000' },
    cwd: sampleRepo(),
    platform: process.platform,
    arch: process.arch,
    now: () => new Date(),
  };
  /** The services of one start of the app: every start reads the same configuration. */
  const start = (version: AppFeatures) => engineServices(commandContext(io, { fetch }), { features: version, allowStalePrices: true });
  return { services: start(features), start, requests, home, settingsFile };
}

describe('a version of the app that calls no model', () => {
  for (const mode of ['byok', 'local'] as const) {
    it(`contacts nothing with a saved ${mode} mode, whatever is typed, and every offline command works`, { timeout: 120_000 }, async () => {
      const { services, requests, home, settingsFile } = configuredServices(mode, NO_MODEL_FEATURES);
      const settingsBefore = readFileSync(settingsFile, 'utf8');
      const configBefore = readFileSync(path.join(home.configDir, 'config.json'), 'utf8');
      const { ui, controller, until, ask } = await open(services, NO_MODEL_FEATURES);
      assert.match(ui.frame(), /The mode you saved \((own API key|local model)\) is not in this version, so the app works offline/);
      await until('mode offline · no scan yet');
      assert.match(ui.frame(), /Press Enter to scan this folder, or type \/ for commands/);
      assert.match(ui.frame(), /Type \/help for commands, or \/scan to scan this folder\./);

      // Before and after a scan, nothing that would reach a model does.
      const refused = async () => {
        await ask('is the login safe?', 'Chat is not in this version: your text was not sent anywhere.');
        await ask('/fix', '/fix is not in this version');
        await ask('/fix HK-0002', '/fix is not in this version: nothing was sent and no file was changed.');
        await ask('/mode byok', 'Mode byok (own API key) is not in this version');
        await ask('/mode local', 'Mode local (local model) is not in this version');
        await ask('/model claude-opus-5-5', '/model is not in this version');
        await ask('/budget 3', '/budget is not in this version');
      };
      await refused();
      assert.match(ui.frame().replace(/\s+/g, ' '), /Type \/ to see what you can do here\. Your coding agent answers questions about the findings: \/handover gives them to it/, 'the answer names what works');

      await ui.submit('/scan');
      await until('Enter  read it');
      await ui.type(KEYS.escape, 60);
      await until('Press Enter to read the 4 findings, or type / for commands');
      await refused();
      assert.equal(readFileSync(settingsFile, 'utf8'), settingsBefore, 'the saved settings stay as they were');
      assert.equal(readFileSync(path.join(home.configDir, 'config.json'), 'utf8'), configBefore);

      await ui.submit('/findings');
      await until('Enter  read it');
      await ui.type(KEYS.down);
      await ui.type(KEYS.enter);
      await until('How to fix it');
      await ui.type('e');
      await until('Fix note');
      assert.doesNotMatch(ui.frame(), /asks your model/);
      await ui.type(KEYS.escape, 60);
      await ui.type(KEYS.escape, 60);
      await until('or type / for commands');

      await ask('/explain HK-0002', 'Evidence chain of HK-0002');
      await ask('/coverage', 'Which files were read');
      await ask('/coverage details', 'Coverage ledger of scan s-mock-1');
      await ask('/routes', '/notes/<int:pk>');
      await ask('/policy', 'Route policy');
      await ask('/history', 'No conversation about');
      await ui.submit('/dismiss HK-0002 checked upstream');
      await until('Dismiss this finding?');
      await ui.type('y');
      await until('Dismissed HK-0002');
      await until('Do you trust it?');
      await ui.type('n');
      await ask('/dismiss list', 'Dismissals');
      await ui.submit('/baseline');
      await until('Write the baseline?');
      await ui.type('y');
      await until('Wrote .hunterkai/baseline.json');
      await ask('/verify', 'Verify: no difference');

      await ask('/mode agent', 'Ask your agent there.');
      await ask('how do I fix it?', 'Chat is not in this version');
      await ask('/fix HK-0002', '/fix is not in this version');
      await ask('/mode offline', 'Mode: offline.');

      assert.deepEqual(requests, [], 'no request left the app');
      assert.equal(existsSync(path.join(home.stateDir, 'chat')), false, 'no conversation was stored');
      assert.equal(controller.getSnapshot().status.spentUsd, 0);
    });
  }

  for (const mode of ['byok', 'local'] as const) {
    it(`saves /mode offline over a saved ${mode} mode, so a version with chat stays offline too`, async () => {
      const { services, start, requests, settingsFile } = configuredServices(mode, NO_MODEL_FEATURES);
      const first = await open(services, NO_MODEL_FEATURES);
      assert.match(first.ui.frame(), /The mode you saved/);
      await first.ask('/mode offline', 'Mode: offline.');
      assert.deepEqual(JSON.parse(readFileSync(settingsFile, 'utf8')), { version: 1, setup_revision: 1, mode: 'offline', budget_usd: 10 });
      await first.ask('/mode offline', 'The mode is already offline.');
      await first.controller.close();

      const second = await open(start(NO_MODEL_FEATURES), NO_MODEL_FEATURES);
      assert.match(second.ui.frame(), /Type \/help for commands/);
      assert.doesNotMatch(second.ui.frame(), /The mode you saved/);
      await second.controller.close();

      const withChat = await open(start(EVERY_FEATURE), EVERY_FEATURE);
      assert.equal(withChat.controller.getSnapshot().status.mode, 'offline');
      await withChat.ask('is the login safe?', 'Chat needs a model, and HunterKai is offline');
      assert.deepEqual(requests, [], 'no request left the app');
    });
  }

  it('refuses in the services too, so no caller can open a model session or look for a model server', async () => {
    const { services, requests } = configuredServices('local', NO_MODEL_FEATURES);
    try {
      await assert.rejects(services.openChat({ root: services.cwd, mode: 'local', budgetUsd: 1 }, () => undefined), /this version of the app calls no model/);
      await assert.rejects(services.openChat({ root: services.cwd, mode: 'byok', budgetUsd: 1 }, () => undefined), /this version of the app calls no model/);
      await assert.rejects(services.probeLocalServers(), /this version of the app calls no model/);
      assert.deepEqual(requests, []);
    } finally {
      await services.close();
    }
  });

  it('lists neither feature in help, in the command menu or in /setup', async () => {
    const services = new FakeServices();
    const { ui, until } = await open(services, NO_MODEL_FEATURES);
    await ui.submit('/help');
    await until('Commands');
    const help = ui.frame();
    assert.match(help, /\/mode \[offline\|agent\]/);
    assert.match(help, /\/dismiss/);
    for (const absent of ['/fix', '/model', '/budget', '/history', 'goes to the model', 'local model', 'own key']) {
      assert.ok(!help.includes(absent), `help must not name ${absent}`);
    }
    await ui.type('/f');
    assert.match(ui.frame(), /\/findings/);
    assert.doesNotMatch(ui.frame(), /\/fix/);
    await ui.type(KEYS.ctrlC);
    await ui.submit('/setup');
    await until('Welcome to HunterKai');
    await ui.type(KEYS.enter);
    await until('Do you trust');
    await ui.type('2');
    await until('How do you want to use HunterKai?');
    assert.doesNotMatch(allOutput(ui.frames), /My own API key|A local model|ask about the code/i);
  });
});

describe('a version of the app with its features', () => {
  it('opens a model session for the same configuration, so the switch is what keeps it closed', async () => {
    const { services, requests } = configuredServices('local', EVERY_FEATURE);
    const { ask } = await open(services, EVERY_FEATURE);
    await ask('is the login safe?', '"tone":"error"');
    assert.ok(requests.length > 0);
    assert.ok(requests.every((url) => url.startsWith('http://localhost:11434/v1/')), requests.join(' '));
  });

  it('can have chat without /fix', async () => {
    const services = new FakeServices();
    services.settings = { ...services.settings, mode: 'byok' };
    services.model = { ...services.model, keySource: 'config' };
    const { ui, ask } = await open(services, { fix: false, ownKeyChat: true });
    assert.match(ui.frame(), /mode byok · model anthropic\/claude-opus-5-5/);
    await ask('where does it start?', 'The flow starts at the request.');
    await ask('/scan', 'Scan s-fake-1');
    await ask('/fix HK-0002', '/fix is not in this version');
    assert.deepEqual(services.script.fixes, []);
  });

  it('can have /fix without chat', async () => {
    const services = new FakeServices();
    services.settings = { ...services.settings, mode: 'byok' };
    services.model = { ...services.model, keySource: 'config' };
    const { ui, ask, until } = await open(services, { fix: true, ownKeyChat: false });
    await ask('where does it start?', 'Chat is not in this version');
    assert.deepEqual(services.script.sent, []);
    await ask('/scan', 'Scan s-fake-1');
    await ui.submit('/fix HK-0002');
    await until('Apply this change to your files?');
    await ui.type('n');
    await until('Not applied. Your files are unchanged');
    assert.deepEqual(services.script.fixes, ['hk1-000000000000000000000002'], 'the finding on screen, by the id that lasts');
  });
});
