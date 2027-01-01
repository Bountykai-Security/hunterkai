/**
 * The question to npm whether there is a newer version, in the app: what the setup and the first
 * lines say about it, and where its answer appears.
 */

import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { App } from '../../src/tui/app.js';
import { AppController, type AppUpdates } from '../../src/tui/app-controller.js';
import type { UpdateNews } from '../../src/update/news.js';
import { FakeServices, KEYS, NO_MODEL_FEATURES, allOutput, waitUntil } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

const IN_THE_SETUP = /Once a day, HunterKai asks npm whether there is a newer version\. It sends nothing about you or your code\./;
const IN_ONE_LINE = /From the next run on, HunterKai asks npm once a day whether there is a newer version\./;
const NEWS: UpdateNews = {
  warning: 'Warning: the publisher of HunterKai has withdrawn version 0.1.0, which you have.',
  available: 'HunterKai 0.1.1 is available, you have 0.1.0.',
  update: 'Update: npm install -g hunterkai@0.1.1',
  where: 'Type it in your home folder, not inside a repository you do not trust.',
  releases: 'Release notes: https://github.com/Bountykai-Security/hunterkai/releases',
};

/** The question of one run, scripted: what the app does with it, and `answer` to give news while it runs. */
function scriptedUpdates(change: Partial<AppUpdates> = {}) {
  const calls: string[] = [];
  let onAnswer: (news: UpdateNews) => void = () => undefined;
  const updates: AppUpdates = {
    personKnows: true,
    news: undefined,
    personWasTold: () => void calls.push('told'),
    ask: async (onNews = () => undefined) => {
      calls.push('ask');
      onAnswer = onNews;
    },
    close: async () => void calls.push('close'),
    ...change,
  };
  return { updates, calls, answer: (news: UpdateNews) => onAnswer(news) };
}

/** Open the app, for a person who has to go through the setup first unless `ready`. */
async function openApp(updates: AppUpdates | undefined, { ready }: { ready: boolean }) {
  const services = new FakeServices();
  if (!ready) services.settings = { ...services.settings, setup_revision: 0 };
  const controller = new AppController(services, { version: '0.1.0', features: NO_MODEL_FEATURES, updates: async () => updates });
  const ui = renderForTest(<App controller={controller} services={services} />);
  opened.push(ui);
  await controller.start();
  const until = (text: string): Promise<void> => waitUntil(() => ui.frame().includes(text), () => ui.frame());
  await until(ready ? 'Type /help for commands' : 'Welcome to HunterKai');
  return { ui, controller, until };
}

describe('the question to npm in the app', () => {
  it('is mentioned on the first screen of the setup, and not asked in that run', async () => {
    for (const leave of ['skip', 'finish'] as const) {
      const { updates, calls } = scriptedUpdates({ personKnows: false });
      const { ui, until } = await openApp(updates, { ready: false });
      assert.match(ui.frame().replace(/[│\s]+/g, ' '), IN_THE_SETUP);
      assert.deepEqual(calls, [], 'the setup can still be closed before anyone read it');
      if (leave === 'skip') {
        await ui.type(KEYS.escape, 60);
        await until('Setup skipped');
      } else {
        await ui.type('2');
        await until('Setup saved');
      }
      assert.deepEqual(calls, ['told']);
      assert.doesNotMatch(ui.frame(), IN_ONE_LINE, 'said once');
    }
  });

  it('is mentioned in one line when the setup was done before, and not asked in that run', async () => {
    const { updates, calls } = scriptedUpdates({ personKnows: false });
    const { ui } = await openApp(updates, { ready: true });
    assert.match(ui.frame(), IN_ONE_LINE);
    assert.deepEqual(calls, ['told']);
  });

  it('shows what is known at the start, and what npm answers while the app runs', async () => {
    const { available, update, where, releases, warning } = NEWS;
    const { updates, calls, answer } = scriptedUpdates({ news: { available, update, where, releases } });
    const { ui, until } = await openApp(updates, { ready: true });
    const rows = (): string[] => ui.frame().split('\n').map((row) => row.trim());
    const first = rows().indexOf(String(available));
    assert.deepEqual(rows().slice(first, first + 4), [available, update, where, releases]);
    assert.doesNotMatch(ui.frame(), IN_ONE_LINE);
    assert.deepEqual(calls, ['ask']);
    answer(NEWS);
    await until(String(warning));
    assert.equal(rows().filter((row) => row === update).length, 2);
    assert.match(ui.frame(), /Type \/help for commands/, 'the app goes on');
  });

  it('is neither mentioned nor asked when it is switched off', async () => {
    for (const ready of [false, true]) {
      const { ui } = await openApp(undefined, { ready });
      await ui.type(KEYS.escape, 60);
      assert.doesNotMatch(allOutput(ui.frames), /npm|newer version/);
    }
  });

  it('ends with the app', async () => {
    const { updates, calls } = scriptedUpdates();
    const { controller } = await openApp(updates, { ready: true });
    await controller.close();
    assert.deepEqual(calls, ['ask', 'close']);
  });
});
