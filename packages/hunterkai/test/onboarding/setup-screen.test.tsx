import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { agentRule } from '../../src/agent-rule/text.js';
import type { AppFeatures } from '../../src/features.js';
import { SetupScreen } from '../../src/onboarding/setup-screen.js';
import type { SetupChoices } from '../../src/onboarding/setup-choices.js';
import { App } from '../../src/tui/app.js';
import { AppController } from '../../src/tui/app-controller.js';
import { setColours } from '../../src/tui/theme.js';
import { EVERY_FEATURE, FakeServices, KEYS, NO_MODEL_FEATURES, allOutput, waitUntil } from '../support/app-fakes.js';
import { atRest, renderForTest, stillClock, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

interface Result {
  choices?: SetupChoices;
  firstScan?: boolean;
  cancelled: boolean;
}

/** The setup as `/setup` shows it, or its screen on a first start. */
async function startSetup(services = new FakeServices(), features: AppFeatures = EVERY_FEATURE, firstRun = false) {
  const result: Result = { cancelled: false };
  const ui = renderForTest(
    <SetupScreen
      services={services}
      settings={services.settings}
      features={features}
      firstRun={firstRun}
      onComplete={(choices, firstScan) => {
        result.choices = choices;
        result.firstScan = firstScan;
      }}
      onCancel={() => {
        result.cancelled = true;
      }}
    />,
  );
  opened.push(ui);
  const until = (text: string | RegExp) =>
    waitUntil(
      () => (typeof text === 'string' ? ui.frame().includes(text) : text.test(ui.frame())),
      () => ui.frame(),
    );
  await until('Welcome to HunterKai');
  return { ui, services, result, until };
}

describe('setup', () => {
  it('opens with what HunterKai does and never does', async () => {
    for (const firstRun of [false, true]) {
      const { ui } = await startSetup(new FakeServices(), EVERY_FEATURE, firstRun);
      const frame = ui.frame();
      assert.match(frame, /never runs, builds, installs or imports the code it scans/);
      assert.match(frame, /sends no telemetry, and a scan makes no network call\./);
      assert.match(frame, /works offline by default/);
      assert.match(frame, /An empty report does not mean the code is secure/);
    }
  });

  it('asks one thing on a first start, and saves nothing it did not ask', async () => {
    for (const [key, firstScan] of [
      [KEYS.enter, true],
      ['1', true],
      ['2', false],
    ] as const) {
      const { ui, result } = await startSetup(new FakeServices(), NO_MODEL_FEATURES, true);
      assert.match(ui.frame(), /Folder: \/work\/project/);
      assert.match(ui.frame(), /Scan this folder now\?/);
      assert.match(ui.frame(), /▌ 1\. Scan now +this changes nothing in the folder/);
      assert.match(ui.frame(), /Enter {2}choose {4}↑↓ {2}move {4}Esc {2}skip/);
      await ui.type(key);
      assert.deepEqual(result.choices, { root: '/work/project', mode: 'offline', budgetUsd: 10 }, 'the folder stays as it is: trusted or not');
      assert.equal(result.firstScan, firstScan);
    }
    const { ui, result, until } = await startSetup(new FakeServices(), NO_MODEL_FEATURES, true);
    await ui.type('3');
    await until('Do you trust the files in this folder?');
    await ui.type(KEYS.escape, 60);
    await until('Scan this folder now?');
    await ui.type(KEYS.escape, 60);
    assert.equal(result.cancelled, true);
    assert.equal(result.choices, undefined);
  });

  it('offers no scan of a folder that holds the records of HunterKai, and says where to go', async () => {
    const homeFolder = (): FakeServices => {
      const services = new FakeServices();
      services.repo = { root: '/home/user', trusted: false, canTrust: false, holdsRecords: true };
      return services;
    };
    const says = (ui: Rendered): string => ui.frame().replace(/[│\s]+/g, ' ');
    const why = /HunterKai keeps its own records in this folder, so it cannot scan it as a whole\. To scan a project, type \/scan and its path, or start HunterKai in its folder\./;
    const first = await startSetup(homeFolder(), NO_MODEL_FEATURES, true);
    assert.match(says(first.ui), why);
    assert.doesNotMatch(first.ui.frame(), /Scan this folder now|Scan now/);
    await first.ui.type(KEYS.enter);
    assert.deepEqual(first.result.choices, { root: '/home/user', mode: 'offline', budgetUsd: 10 });
    assert.equal(first.result.firstScan, false);

    const { ui, result, until } = await startSetup(homeFolder(), NO_MODEL_FEATURES, true);
    await ui.type('2');
    await until('Trust cannot be recorded here');
    await ui.type(KEYS.enter);
    await until('How do you want to use HunterKai?');
    await ui.type('1');
    await until('Ready');
    assert.match(says(ui), why);
    assert.doesNotMatch(ui.frame(), /Scan this folder now|Scan now/);
    await ui.type(KEYS.enter);
    assert.deepEqual(result.choices, { root: '/home/user', mode: 'offline', budgetUsd: 10 });
    assert.equal(result.firstScan, false);
  });

  it('sets up offline mode and a trusted folder, and offers a first scan', async () => {
    const { ui, services, result, until } = await startSetup();
    await ui.type(KEYS.enter);
    await until('Do you trust the files in this folder?');
    assert.match(ui.frame(), /\/work\/project/);
    assert.match(ui.frame(), /▌ 2\. No, scan it without its settings/, 'an untrusted folder starts on "No"');
    await ui.type('1');
    await until('How should HunterKai use models?');
    await ui.type('1');
    await until('Scan this folder now?');
    assert.match(ui.frame(), /This folder: trusted/);
    assert.match(ui.frame(), /Mode: offline/);
    await ui.type('1');
    assert.deepEqual(result.choices, { root: '/work/project', trustFolder: true, mode: 'offline', budgetUsd: 10 });
    assert.equal(result.firstScan, true);
    assert.ok(!services.calls.includes('probeLocalServers'), 'nothing is probed');
    assert.deepEqual(services.agentRuns, []);
  });

  it('takes an API key in a masked field and never renders it', async () => {
    const key = 'sk-ant-api-key-for-setup-test-0001';
    const { ui, result, until } = await startSetup();
    await ui.type(KEYS.enter);
    await until('Do you trust');
    await ui.type('2');
    await until('How should HunterKai use models');
    await ui.type('2');
    await until('Which provider?');
    await ui.type('1');
    await until('Model id');
    assert.match(ui.frame(), /> claude-opus-5-5/);
    await ui.type(KEYS.enter);
    await until('Your Anthropic API key');
    await ui.type('short');
    await ui.type(KEYS.enter);
    await until('too short to be an API key');
    for (let i = 0; i < 5; i++) await ui.type(KEYS.backspace, 10);
    await ui.type(key);
    await until(`(${key.length} characters, hidden)`);
    await ui.type(KEYS.enter);
    await until('Spending cap');
    await ui.type(`${KEYS.backspace}${KEYS.backspace}`);
    await ui.type('4.5');
    await ui.type(KEYS.enter);
    await until('Scan this folder now?');
    assert.match(ui.frame(), /Key: the key you typed \(saved, never shown\)/);
    assert.match(ui.frame(), /Spending cap: \$4\.50/);
    await ui.type('2');
    assert.deepEqual(result.choices, {
      root: '/work/project',
      trustFolder: false,
      mode: 'byok',
      budgetUsd: 4.5,
      provider: { id: 'anthropic', model: 'claude-opus-5-5', key },
    });
    assert.equal(result.firstScan, false);
    const output = allOutput(ui.frames);
    assert.ok(!output.includes(key), 'the key never reaches the screen');
    assert.ok(!output.includes(key.slice(0, 12)), 'not even a prefix of it');
  });

  it('takes a line whose Enter arrives in one chunk with it, and says who can read the key', async () => {
    const key = 'sk-ant-api-key-for-setup-test-0002';
    for (const platform of ['linux', 'win32'] as const) {
      const services = new FakeServices();
      services.platform = platform;
      const { ui, result, until } = await startSetup(services);
      await ui.type('\r\r');
      await until('Do you trust');
      await ui.type('2\r');
      await until('How should HunterKai use models');
      await ui.type('2');
      await until('Which provider?');
      await ui.type('1');
      await until('Model id');
      await ui.type(KEYS.enter);
      await until('Your Anthropic API key');
      const text = ui.frame().replace(/\s*│\n│\s*/g, ' ');
      if (platform === 'win32') {
        assert.match(text, /with the permissions of the folder it is in \(by default your application data folder\)/);
        assert.doesNotMatch(text, /readable by you only/);
      } else assert.match(text, /readable by you only/);
      await ui.type(`${key}\r`);
      await until('Spending cap');
      await ui.type('\u007f\u007f7\r');
      await until('Scan this folder now?');
      assert.match(ui.frame(), /Spending cap: \$7\.00/);
      await ui.type('2');
      assert.equal(result.choices?.provider?.key, key);
      assert.ok(!allOutput(ui.frames).includes(key));
    }
  });

  it('checks a base URL and a model id for an OpenAI-compatible server', async () => {
    const { ui, result, until } = await startSetup();
    await ui.type(KEYS.enter);
    await until('Do you trust');
    await ui.type('2');
    await until('How should HunterKai use models');
    await ui.type('2');
    await until('Which provider?');
    await ui.type('2');
    await until('API base URL');
    assert.match(ui.frame(), /> https:\/\/api\.openai\.com\/v1/);
    await ui.type('\u0015');
    await ui.type('http://models.example.com/v1');
    await ui.type(KEYS.enter);
    await until('must use https');
    await ui.type('\u0015');
    await ui.type('https://models.example.com/v1');
    await ui.type(KEYS.enter);
    await until('Model id');
    await ui.type(KEYS.enter);
    await until('type a model id');
    await ui.type('chat-model-1');
    await ui.type(KEYS.enter);
    await until('Your OpenAI-compatible API key');
    await ui.type('openai-compatible-key-123');
    await ui.type(KEYS.enter);
    await until('Spending cap');
    await ui.type(KEYS.enter);
    await until('Scan this folder now?');
    await ui.type('2');
    assert.deepEqual(result.choices?.provider, {
      id: 'openai',
      model: 'chat-model-1',
      baseUrl: 'https://models.example.com/v1',
      key: 'openai-compatible-key-123',
    });
  });

  it('keeps a key from the environment without asking for one', async () => {
    const services = new FakeServices();
    services.model = { ...services.model, keySource: 'environment' };
    const { ui, result, until } = await startSetup(services);
    await ui.type(KEYS.enter);
    await until('Do you trust');
    await ui.type('2');
    await until('How should');
    await ui.type('2');
    await until('Which provider?');
    await ui.type('1');
    await until('Model id');
    await ui.type(KEYS.enter);
    await until('Your key is read from HUNTERKAI_ANTHROPIC_API_KEY');
    await ui.type(KEYS.enter);
    await until('Spending cap');
    await ui.type(KEYS.enter);
    await until('Scan this folder now?');
    await ui.type('2');
    assert.equal(result.choices?.provider?.key, undefined);
  });

  it('looks for local model servers only when asked', async () => {
    const services = new FakeServices();
    services.probes = [
      { server: { id: 'ollama', name: 'Ollama', baseUrl: 'http://localhost:11434/v1' }, reachable: true, models: ['llama3:8b', 'qwen:7b'] },
      { server: { id: 'lm-studio', name: 'LM Studio', baseUrl: 'http://localhost:1234/v1' }, reachable: false, reason: 'not running (connection refused)' },
    ];
    const { ui, result, until } = await startSetup(services);
    await ui.type(KEYS.enter);
    await until('Do you trust');
    await ui.type('2');
    await until('How should');
    await ui.type('3');
    await until('It checks only now, once, and only these addresses');
    assert.match(ui.frame(), /http:\/\/localhost:11434\/v1/);
    assert.match(ui.frame(), /http:\/\/localhost:1234\/v1/);
    assert.ok(!services.calls.includes('probeLocalServers'), 'no probe before the user chooses');
    await ui.type('1');
    await until('Choose a local model');
    assert.equal(services.calls.filter((c) => c === 'probeLocalServers').length, 1);
    assert.match(ui.frame(), /LM Studio: not running/);
    await ui.type(KEYS.down);
    await ui.type(KEYS.enter);
    await until('Spending cap');
    await ui.type(KEYS.enter);
    await until('Local model: qwen:7b at http://localhost:11434/v1');
    await ui.type('2');
    assert.deepEqual(result.choices?.provider, { id: 'openai', model: 'qwen:7b', baseUrl: 'http://localhost:11434/v1' });
  });

  it('accepts only a local address for another local server', async () => {
    const { ui, result, until } = await startSetup();
    await ui.type(KEYS.enter);
    await until('Do you trust');
    await ui.type('2');
    await until('How should');
    await ui.type('3');
    await until('A local model');
    await ui.type('2');
    await until('Address of your local server');
    await ui.type('http://192.168.1.20:8080/v1');
    await ui.type(KEYS.enter);
    await until('must run on this machine');
    await ui.type('\u0015');
    await ui.type('http://127.0.0.1:8080/v1');
    await ui.type(KEYS.enter);
    await until('Model id');
    await ui.type('local-model');
    await ui.type(KEYS.enter);
    await until('Spending cap');
    await ui.type(KEYS.enter);
    await until('Scan this folder now?');
    await ui.type('2');
    assert.deepEqual(result.choices?.provider, { id: 'openai', model: 'local-model', baseUrl: 'http://127.0.0.1:8080/v1' });
  });

  it('names the hosts as they are called now, and says where an agent sends what it reads', async () => {
    for (const features of [EVERY_FEATURE, NO_MODEL_FEATURES]) {
      const { ui, until } = await startSetup(new FakeServices(), features);
      const text = () => ui.frame().replace(/\s*│\n│\s*/g, ' ');
      if (features === NO_MODEL_FEATURES) assert.match(text(), /If you connect your agent, it uses its own model and sends what it reads to its own provider\./);
      await ui.type(KEYS.enter);
      await until('Do you trust');
      await ui.type('2');
      await until('Use HunterKai inside my agent');
      assert.match(text(), /Claude Code, Codex or Cursor \(now Grok Build\) calls HunterKai over MCP and sends what it reads to its own provider/);
      await ui.type(features === EVERY_FEATURE ? '4' : '2');
      await until('Which agent?');
      assert.match(text(), /3\. Cursor \(now Grok Build\)/);
      assert.match(text(), /What it reads, the findings and the code they quote included, it sends to its own provider\./);
    }
  });

  it('registers with an agent host only after showing the command and a yes', async () => {
    const { ui, services, result, until } = await startSetup();
    await ui.type(KEYS.enter);
    await until('Do you trust');
    await ui.type('2');
    await until('How should');
    await ui.type('4');
    await until('Which agent?');
    await ui.type('1');
    await until('Run this now?');
    assert.match(ui.frame(), /would run: claude mcp add --scope user hunterkai/);
    assert.deepEqual(services.agentRuns, [{ host: 'claude-code', dryRun: true }]);
    assert.doesNotMatch(ui.frame(), /Press y or n/);
    await ui.type(KEYS.enter);
    assert.deepEqual(services.agentRuns.length, 1, 'Enter is not a yes');
    await until('Press y or n. Esc means no.');
    await ui.type('y');
    await until('Registered');
    assert.deepEqual(services.agentRuns[1], { host: 'claude-code', dryRun: false });
    assert.deepEqual(services.pushRules, []);
    await ui.type(KEYS.enter);
    await until('Shall Claude Code check its changes before it pushes, in all your projects?');
    await ui.type('n');
    await until('Not written. Do it later with: hunterkai init --all-projects --host claude-code');
    await ui.type(KEYS.enter);
    await until('Scan this folder now?');
    assert.match(ui.frame(), /Agent: Claude Code \(registered\)/);
    await ui.type('2');
    assert.equal(result.choices?.mode, 'agent');
    assert.equal(result.choices?.agentHost, 'claude-code');
    assert.deepEqual(services.pushRules, [{ host: 'claude-code', write: false }]);
  });

  /** Register an agent, and go on to what comes after it. */
  async function registered(choice: string, columns = 100, rows = 30) {
    const services = new FakeServices();
    const nothing = (): void => undefined;
    const ui = renderForTest(
      <SetupScreen services={services} settings={services.settings} features={NO_MODEL_FEATURES} firstRun={false} connectsAgent onComplete={nothing} onCancel={nothing} />,
      columns,
      rows,
    );
    opened.push(ui);
    const until = (text: string) => waitUntil(() => ui.frame().includes(text), () => ui.frame());
    await until('Which agent?');
    await ui.type(choice);
    await until('Run this now?');
    await ui.type('y');
    await until('Registered');
    await ui.type(KEYS.enter);
    await until('Check before each push');
    return { ui, services, until, words: () => ui.frame().replace(/[│\s]+/g, ' ') };
  }

  it('writes the rule to check before a push only after it showed the place and got a yes', async () => {
    for (const [columns, rows] of [[80, 24], [60, 24], [100, 40]] as const) {
      const { ui, services, until, words } = await registered('1', columns, rows);
      await until('Shall Claude Code');
      assert.match(words(), /\/home\/user\/\.claude\/rules\/hunterkai\.md: a new file/);
      assert.match(words(), /An agent can overlook a rule\. To read it before you decide: hunterkai init --all-projects --host claude-code --dry-run/);
      assert.match(words(), /Shall Claude Code check its changes before it pushes, in all your projects\? y yes n no/);
      assert.ok(ui.frame().split('\n').length < rows, `${columns}x${rows}:\n${ui.frame()}`);
      await ui.type(KEYS.enter);
      await until('Press y or n. Esc means no.');
      assert.deepEqual(services.pushRules, [{ host: 'claude-code', write: false }], 'Enter is not a yes');
      await ui.type('y');
      await until('Wrote /home/user/.claude/rules/hunterkai.md.');
      assert.deepEqual(services.pushRules[1], { host: 'claude-code', write: true });
      await ui.type(KEYS.enter);
      await until('Scan this folder now?');
    }
  });

  it('says what stood in the way of the rule', async () => {
    const services = new FakeServices();
    services.pushRule = async () => {
      throw new Error('CODEX_HOME must be an absolute path');
    };
    const { ui, until } = await startSetup(services, NO_MODEL_FEATURES);
    await ui.type(KEYS.enter);
    await until('Do you trust');
    await ui.type('2');
    await until('How do you want');
    await ui.type('2');
    await until('Which agent?');
    await ui.type('2');
    await until('Run this now?');
    await ui.type('y');
    await until('Registered');
    await ui.type(KEYS.enter);
    await until('CODEX_HOME must be an absolute path');
    await ui.type(KEYS.enter);
    await until('Scan this folder now?');
  });

  it('shows the rule for an agent that keeps it in its app, without a border in it, where the window has room', async () => {
    const rule = agentRule('all-projects');
    for (const [columns, rows, fits] of [[80, 24, false], [79, 60, false], [80, 44, true], [140, 60, true]] as const) {
      const { ui, services, until, words } = await registered('3', columns, rows);
      await until('keeps rules for all projects in its app');
      assert.equal(ui.frame().includes(rule), fits, ui.frame());
      assert.ok(ui.frame().split('\n').length <= rows - 4, `${columns}x${rows}: the status bar has room too\n${ui.frame()}`);
      assert.match(words(), fits ? /open Customize, then Rules, and paste the text below this box there\./ : /that this command shows: hunterkai init --all-projects --host cursor/);
      await ui.type(KEYS.enter);
      await until('Scan this folder now?');
      assert.ok(!ui.frame().includes('hunterkai:begin'));
      assert.deepEqual(services.pushRules, [{ host: 'cursor', write: false }]);
    }
  });

  it('does not register when the user says no', async () => {
    const { ui, services, until } = await startSetup();
    await ui.type(KEYS.enter);
    await until('Do you trust');
    await ui.type('2');
    await until('How should');
    await ui.type('4');
    await until('Which agent?');
    await ui.type('3');
    await until('Run this now?');
    await ui.type('n');
    await until('Not registered');
    assert.deepEqual(services.agentRuns, [{ host: 'cursor', dryRun: true }]);
  });

  it('goes back with Esc, and leaves from the first step', async () => {
    const { ui, result, until } = await startSetup();
    await ui.type(KEYS.enter);
    await until('Do you trust');
    await ui.type(KEYS.escape, 60);
    await until('Welcome to HunterKai');
    await ui.type(KEYS.escape, 60);
    assert.equal(result.cancelled, true);
    assert.equal(result.choices, undefined);
  });
});

describe('the first screen of a first start', () => {
  const show = async (columns: number, rows: number, { features = NO_MODEL_FEATURES, root = '/work/project', asksForUpdates = true, terminal = false } = {}): Promise<Rendered> => {
    const services = new FakeServices();
    services.repo = { ...services.repo, root };
    const nothing = (): void => undefined;
    const ui = renderForTest(
      <SetupScreen services={services} settings={services.settings} features={features} firstRun asksForUpdates={asksForUpdates} onComplete={nothing} onCancel={nothing} />,
      columns,
      rows,
      { terminal },
    );
    opened.push(ui);
    await waitUntil(() => ui.frame().includes('Welcome to HunterKai'), () => ui.frame());
    return ui;
  };
  const words = (frame: string): string => frame.replace(/\s+/g, ' ');
  const LOGO_ROW = /^ {5}██ {3}██ {3}██ {2}██ {2}██ ██ {2}██ ██▄ {2}██/m;

  it('begins with the logo where there is room, and fits the window with every word', async () => {
    for (const [columns, rows, large] of [
      [60, 24, false],
      [80, 24, true],
      [100, 30, true],
      [120, 40, true],
      [200, 50, true],
    ] as const) {
      for (const colours of [true, false]) {
        for (const features of [NO_MODEL_FEATURES, EVERY_FEATURE]) {
          setColours(colours, 'every');
          const ui = await show(columns, rows, { features });
          const frame = ui.frame();
          assert.equal(LOGO_ROW.test(frame), large, frame);
          for (const part of [
            '/// Welcome to HunterKai',
            'by BountyKai',
            'HunterKai looks for security weaknesses in Python and JavaScript/TypeScript code: places where outside data reaches a dangerous call, and risky lines.',
            'It never runs, builds, installs or imports the code it scans.',
            'It sends no telemetry, and a scan makes no network call.',
            'HunterKai asks npm whether there is a newer version. It sends nothing about you or your code.',
            'An empty report does not mean the code is secure.',
            'Folder: /work/project',
            'Scan this folder now?',
            '▌ 1. Scan now this changes nothing in the folder',
            '2. Not now',
            '3. Look at the settings first',
          ]) {
            assert.ok(words(frame).includes(part), `${part}\n${frame}`);
          }
          const lines = frame.split('\n');
          assert.ok(lines.length < rows, `${lines.length} of ${rows} rows:\n${frame}`);
          for (const line of lines) assert.ok([...line].length <= columns, line);
          assert.doesNotMatch(frame, /…/);
        }
      }
    }
    setColours(true, 'every');
  });

  it('says more only about the chosen line where the window has no room for all', async () => {
    const ui = await show(60, 24);
    assert.doesNotMatch(ui.frame(), /to scan another folder/);
    await ui.type(KEYS.down);
    assert.match(words(ui.frame()), /1\. Scan now ▌ 2\. Not now to scan another folder, type \/scan and its path/);
    assert.ok(ui.frame().split('\n').length < 24, ui.frame());
  });

  it('gives up the large logo for the whole of a long folder name', async () => {
    const root = `/work/customers/${'a-folder-with-a-long-name/'.repeat(8)}project`;
    const ui = await show(80, 24, { root });
    assert.ok(ui.frame().replace(/\s/g, '').includes(`Folder:${root}`), ui.frame());
    assert.doesNotMatch(ui.frame(), LOGO_ROW);
    assert.ok(ui.frame().split('\n').length < 24, ui.frame());
  });

  it('draws the claw mark once where something may move, in under half a second, and nobody has to wait for it', async (t) => {
    const clock = stillClock(t);
    const ui = await show(80, 24, { terminal: true });
    await ui.type(KEYS.down);
    // The question is there, and takes keys.
    await waitUntil(() => /▌ 2\. Not now/.test(ui.frame()), () => ui.frame());
    assert.ok(!ui.frames.some((frame) => LOGO_ROW.test(frame)), 'the strokes come one by one');
    clock.passed = 499;
    await waitUntil(() => LOGO_ROW.test(ui.frame()), () => ui.frame());
    await atRest(ui, clock);
    const whole = ui.frames.map((frame) => LOGO_ROW.test(frame));
    assert.deepEqual(whole, [...whole].sort(), 'it is drawn once');
  });
});

describe('setup in a version of the app that calls no model', () => {
  it('offers only offline and inside an agent, and mentions no key, local model or cap', async () => {
    const services = new FakeServices();
    // A mode saved by a version that had it: setup starts on offline instead.
    services.settings = { ...services.settings, mode: 'byok' };
    services.model = { ...services.model, keySource: 'config' };
    const { ui, result, until } = await startSetup(services, NO_MODEL_FEATURES);
    assert.match(ui.frame(), /This app works offline and calls no model/);
    await ui.type(KEYS.enter);
    await until('Do you trust');
    await ui.type('2');
    await until('How do you want to use HunterKai?');
    assert.match(ui.frame(), /▌ 1\. Offline/);
    assert.match(ui.frame(), /2\. Use HunterKai inside my agent/);
    assert.doesNotMatch(ui.frame(), /3\./);
    await ui.type('3');
    await ui.type('4');
    assert.match(ui.frame(), /How do you want to use HunterKai\?/, 'the numbers of the missing choices do nothing');
    await ui.type('1');
    await until('Scan this folder now?');
    await ui.type('2');
    assert.deepEqual(result.choices, { root: '/work/project', trustFolder: false, mode: 'offline', budgetUsd: 10 });
    assert.ok(!services.calls.includes('probeLocalServers'));
    assert.doesNotMatch(allOutput(ui.frames), /API key|local model|own key|Spending cap|Which provider/i);
  });

  it('still connects an agent host after a yes', async () => {
    const { ui, services, result, until } = await startSetup(new FakeServices(), NO_MODEL_FEATURES);
    await ui.type(KEYS.enter);
    await until('Do you trust');
    await ui.type('2');
    await until('How do you want');
    await ui.type('2');
    await until('Which agent?');
    await ui.type('1');
    await until('Run this now?');
    await ui.type('y');
    await until('Registered');
    assert.deepEqual(services.agentRuns.map((run) => run.dryRun), [true, false]);
    await ui.type(KEYS.enter);
    await until('Shall Claude Code');
    await ui.type('y');
    await until('Wrote /home/user/.claude/rules/hunterkai.md.');
    await ui.type(KEYS.enter);
    await until('Scan this folder now?');
    await ui.type('2');
    assert.equal(result.choices?.mode, 'agent');
  });
});

describe('first start of the app', () => {
  it('opens setup, saves it, and runs the first scan when asked', async () => {
    const services = new FakeServices();
    services.settings = { version: 1, setup_revision: 0, mode: 'offline', budget_usd: 10 };
    const controller = new AppController(services, { version: '0.1.0', features: EVERY_FEATURE });
    const ui = renderForTest(<App controller={controller} services={services} />);
    opened.push(ui);
    await controller.start();
    const until = (text: string) => waitUntil(() => ui.frame().includes(text), () => ui.frame());
    await until('Welcome to HunterKai');
    assert.doesNotMatch(ui.frame(), /HunterKai 0\.1\.0|Type \/help/, 'the first screen stands alone');
    const before = ui.frames.slice(0, ui.frames.findIndex((frame) => frame.includes('Welcome to HunterKai'))).map((frame) => frame.trim());
    assert.deepEqual([...new Set(before)].filter((frame) => frame !== ''), ['Starting HunterKai…'], 'one line stands until there is something to ask');
    await ui.type(KEYS.enter);
    await until('Setup saved');
    await until('Kept in /home/user/.config/hunterkai, outside every repository. /setup changes it.');
    await until('Scan s-fake-1');
    assert.deepEqual(services.saved, [{ root: '/work/project', mode: 'offline', budgetUsd: 10 }]);
    assert.ok(services.calls.includes('scan . audit=false'));
    await until('Enter  read it');
  });

  it('can walk through every setting first', async () => {
    const services = new FakeServices();
    services.settings = { version: 1, setup_revision: 0, mode: 'offline', budget_usd: 10 };
    const controller = new AppController(services, { version: '0.1.0', features: EVERY_FEATURE });
    const ui = renderForTest(<App controller={controller} services={services} />);
    opened.push(ui);
    await controller.start();
    const until = (text: string) => waitUntil(() => ui.frame().includes(text), () => ui.frame());
    await until('Welcome to HunterKai');
    await ui.type('3');
    await until('Do you trust');
    await ui.type('1');
    await until('How should');
    await ui.type('1');
    await until('This folder: trusted');
    await ui.type('2');
    await until('Setup saved');
    await until('Press Enter to scan this folder');
    assert.deepEqual(services.saved, [{ root: '/work/project', trustFolder: true, mode: 'offline', budgetUsd: 10 }]);
    assert.ok(!services.calls.some((c) => c.startsWith('scan ')));
  });

  it('skips setup with Esc and stays offline', async () => {
    const services = new FakeServices();
    services.settings = { version: 1, setup_revision: 0, mode: 'offline', budget_usd: 10 };
    const controller = new AppController(services, { version: '0.1.0', features: EVERY_FEATURE });
    const ui = renderForTest(<App controller={controller} services={services} />);
    opened.push(ui);
    await controller.start();
    await waitUntil(() => ui.frame().includes('Welcome to HunterKai'), () => ui.frame());
    await ui.type(KEYS.escape, 60);
    await waitUntil(() => ui.frame().includes('Setup skipped'), () => ui.frame());
    assert.equal(services.saved.length, 0);
  });
});
