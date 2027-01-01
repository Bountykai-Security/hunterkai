import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { loadSettings, needsSetup, parseBudget, formatDollars, saveSettings } from '../../src/onboarding/app-settings.js';
import { checkModelId, saveSetupChoices, withProviderChoice } from '../../src/onboarding/setup-choices.js';
import { redactor } from '../../src/redact.js';
import { tempDir } from '../support/helpers.js';

function store() {
  const dir = tempDir('hunterkai-setup-');
  return { configDir: path.join(dir, 'config'), root: path.join(dir, 'repo'), platform: process.platform, now: () => new Date('2026-11-01T00:00:00Z') };
}

describe('app settings', () => {
  it('start with setup pending, and round-trip through the file', async () => {
    const s = store();
    const initial = await loadSettings(s.configDir);
    assert.equal(needsSetup(initial), true);
    await saveSettings(s.configDir, { version: 1, setup_revision: 1, mode: 'local', budget_usd: 3.5, agent_host: 'codex' });
    const loaded = await loadSettings(s.configDir);
    assert.equal(needsSetup(loaded), false);
    assert.equal(loaded.mode, 'local');
  });

  it('parse budgets strictly', () => {
    assert.deepEqual(parseBudget('10'), { usd: 10 });
    assert.deepEqual(parseBudget(' $2.50 '), { usd: 2.5 });
    for (const bad of ['0', '-1', 'ten', '1e3', '1.234', '1000000', '']) assert.ok('error' in parseBudget(bad), bad);
    assert.equal(formatDollars(0.125), '$0.13');
  });

  it('check model ids', () => {
    assert.equal(checkModelId('claude-opus-5-5'), undefined);
    assert.ok(checkModelId(''));
    assert.ok(checkModelId('has space'));
    assert.ok(checkModelId('x'.repeat(201)));
  });
});

describe('saving setup', () => {
  it('writes the key and provider to the configuration, never to the lines it reports', async () => {
    const s = store();
    const key = 'sk-ant-setup-test-key-0123456789';
    const lines = await saveSetupChoices(s, {
      root: s.root,
      trustFolder: true,
      mode: 'byok',
      provider: { id: 'anthropic', model: 'claude-opus-5-5', key },
      budgetUsd: 5,
    });
    for (const line of lines) assert.ok(!line.includes(key), line);
    assert.ok(lines.includes('Mode: byok. Spending cap: $5.00.'), lines.join('\n'));
    assert.ok(lines.some((l) => l.includes('now trusted')));
    const config = JSON.parse(readFileSync(path.join(s.configDir, 'config.json'), 'utf8'));
    assert.deepEqual(config.byok, { provider: 'anthropic', model: 'claude-opus-5-5' });
    assert.equal(config.keys.anthropic, key);
    const trust = JSON.parse(readFileSync(path.join(s.configDir, 'trust.json'), 'utf8'));
    assert.equal(trust.repositories[0].path, s.root);
    const settings = await loadSettings(s.configDir);
    assert.deepEqual(settings, { version: 1, setup_revision: 1, mode: 'byok', budget_usd: 5 });
    assert.equal(redactor.redact(`log ${key}`), 'log [redacted]', 'the key is redacted from now on');
  });

  it('records a local model as an OpenAI-compatible loopback server with no key', async () => {
    const s = store();
    await saveSetupChoices(s, {
      root: s.root,
      mode: 'local',
      provider: { id: 'openai', model: 'llama3:8b', baseUrl: 'http://localhost:11434/v1' },
      budgetUsd: 10,
    });
    const config = JSON.parse(readFileSync(path.join(s.configDir, 'config.json'), 'utf8'));
    assert.deepEqual(config.byok, { provider: 'openai', model: 'llama3:8b', base_url: 'http://localhost:11434/v1' });
    assert.equal(config.keys, undefined);
  });

  it('keeps provider settings untouched in offline and agent modes, and can stop trusting', async () => {
    const s = store();
    await saveSetupChoices(s, { root: s.root, trustFolder: true, mode: 'byok', provider: { id: 'anthropic', model: 'claude-opus-5-5' }, budgetUsd: 10 });
    const lines = await saveSetupChoices(s, { root: s.root, trustFolder: false, mode: 'agent', agentHost: 'cursor', budgetUsd: 10 });
    assert.ok(lines.some((l) => l.includes('no longer trusted')));
    assert.ok(lines.includes('Mode: agent.'), 'a mode that calls no model names no spending cap');
    const config = JSON.parse(readFileSync(path.join(s.configDir, 'config.json'), 'utf8'));
    assert.equal(config.byok.model, 'claude-opus-5-5');
    assert.equal((await loadSettings(s.configDir)).agent_host, 'cursor');
  });

  it('says who can read the saved key only as far as it is true', async () => {
    const provider = { id: 'anthropic', model: 'claude-opus-5-5', key: 'sk-ant-saved-key-0003' } as const;
    const saved = async (platform: NodeJS.Platform): Promise<string> => {
      const s = { ...store(), platform };
      return (await saveSetupChoices(s, { root: s.root, mode: 'byok', provider, budgetUsd: 10 })).join('\n');
    };
    assert.match(await saved('linux'), /config\.json \(readable by you only\)/);
    const onWindows = await saved('win32');
    assert.match(onWindows, /with the permissions of the folder it is in/);
    assert.doesNotMatch(onWindows, /you only/);
  });

  it('refuses a remote plain-http base URL', () => {
    assert.throws(
      () => withProviderChoice({ version: 1 }, { id: 'openai', model: 'm', baseUrl: 'http://example.com/v1' }),
      /https/,
    );
  });
});
