import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { DEFAULT_CALL_TIMEOUT_MS } from '../src/byok/setup.js';
import {
  CONFIG_KEYS,
  MAX_CALL_TIMEOUT_MS,
  checkBaseUrl,
  configKey,
  emptyConfig,
  getConfigValue,
  loadConfig,
  parseConfigValue,
  saveConfig,
  withConfigValue,
} from '../src/config.js';
import { UsageError } from '../src/errors.js';
import { TrustStore } from '../src/trust.js';
import { tempDir } from './support/helpers.js';

describe('configuration file', () => {
  it('is empty when missing and round-trips through save', async () => {
    const dir = tempDir();
    assert.deepEqual(await loadConfig(dir), emptyConfig());
    let config = withConfigValue(emptyConfig(), configKey('byok.model'), 'claude-sonnet-5-5');
    config = withConfigValue(config, configKey('byok.concurrency'), 3);
    await saveConfig(dir, config);
    const loaded = await loadConfig(dir);
    assert.equal(getConfigValue(loaded, configKey('byok.model')), 'claude-sonnet-5-5');
    assert.equal(getConfigValue(loaded, configKey('byok.concurrency')), 3);
    const unset = withConfigValue(loaded, configKey('byok.model'), undefined);
    assert.equal(getConfigValue(unset, configKey('byok.model')), undefined);
  });

  it('rejects invalid files with a usage error', async () => {
    const dir = tempDir();
    writeFileSync(path.join(dir, 'config.json'), '{"version": 1, "byok": {"modle": "x"}}');
    await assert.rejects(loadConfig(dir), UsageError);
    writeFileSync(path.join(dir, 'config.json'), '{not json');
    await assert.rejects(loadConfig(dir), /not valid JSON/);
    writeFileSync(path.join(dir, 'config.json'), '{"version": 2}');
    await assert.rejects(loadConfig(dir), UsageError);
  });

  it('writes the file readable by the user only on POSIX', { skip: process.platform === 'win32' }, async () => {
    const dir = path.join(tempDir(), 'nested');
    await saveConfig(dir, emptyConfig());
    const { statSync } = await import('node:fs');
    assert.equal(statSync(path.join(dir, 'config.json')).mode & 0o777, 0o600);
  });
});

describe('configuration values', () => {
  it('validates each kind', () => {
    assert.equal(parseConfigValue('byok.provider', configKey('byok.provider'), 'openai'), 'openai');
    assert.equal(parseConfigValue('byok.skeptic', configKey('byok.skeptic'), 'false'), false);
    assert.throws(() => parseConfigValue('byok.skeptic', configKey('byok.skeptic'), 'off'), UsageError);
    assert.throws(() => parseConfigValue('byok.provider', configKey('byok.provider'), 'other'), UsageError);
    assert.equal(parseConfigValue('byok.max_output_tokens', configKey('byok.max_output_tokens'), '4096'), 4096);
    assert.throws(() => parseConfigValue('byok.max_output_tokens', configKey('byok.max_output_tokens'), '0'), UsageError);
    assert.throws(() => parseConfigValue('byok.max_output_tokens', configKey('byok.max_output_tokens'), '1e9'), UsageError);
    assert.equal(parseConfigValue('prices.allow_stale', configKey('prices.allow_stale'), 'true'), true);
    assert.throws(() => parseConfigValue('prices.allow_stale', configKey('prices.allow_stale'), 'yes'), UsageError);
    assert.equal(parseConfigValue('updates.check', configKey('updates.check'), 'false'), false);
    assert.throws(() => parseConfigValue('updates.check', configKey('updates.check'), 'off'), UsageError);
    assert.equal(parseConfigValue('engine.sha256', configKey('engine.sha256'), 'AB'.repeat(32)), 'ab'.repeat(32));
    assert.throws(() => parseConfigValue('engine.path', configKey('engine.path'), 'relative/engine'), UsageError);
    assert.throws(() => parseConfigValue('byok.model', configKey('byok.model'), 'has space'), UsageError);
    assert.throws(() => configKey('nope'), /unknown configuration key/);
    assert.ok(Object.keys(CONFIG_KEYS).includes('keys.anthropic'));
  });

  it('refuses a longer wait for a call than 300 seconds, and says why', async () => {
    const key = configKey('byok.timeout_ms');
    assert.equal(parseConfigValue('byok.timeout_ms', key, '300000'), 300_000);
    assert.throws(() => parseConfigValue('byok.timeout_ms', key, '300001'), {
      name: 'UsageError',
      message: 'byok.timeout_ms must be between 1000 and 300000: HunterKai waits at most 300 seconds for the answer to a call',
    });
    assert.throws(() => parseConfigValue('byok.timeout_ms', key, '999'), { message: 'byok.timeout_ms must be between 1000 and 300000' });
    assert.match(key.description, /in milliseconds \(default 300000, which is also the most\)/);
    // The same in a file that was written by hand.
    const dir = tempDir();
    writeFileSync(path.join(dir, 'config.json'), JSON.stringify({ version: 1, byok: { timeout_ms: 600_000 } }));
    await assert.rejects(
      loadConfig(dir),
      /\(byok\.timeout_ms: must be at most 300000: HunterKai waits at most 300 seconds for the answer to a call\); fix it or remove it/,
    );
    assert.equal(DEFAULT_CALL_TIMEOUT_MS, MAX_CALL_TIMEOUT_MS);
  });

  it('accepts only https base URLs, or http to this machine', () => {
    assert.equal(checkBaseUrl('https://api.example.com/v1/'), 'https://api.example.com/v1');
    assert.equal(checkBaseUrl('http://localhost:8080/v1'), 'http://localhost:8080/v1');
    assert.equal(checkBaseUrl('http://127.0.0.1:8080'), 'http://127.0.0.1:8080');
    assert.throws(() => checkBaseUrl('http://api.example.com'), /https/);
    assert.throws(() => checkBaseUrl('https://user:pw@api.example.com'), /credentials/);
    assert.throws(() => checkBaseUrl('https://api.example.com/?x=1'), /query/);
    assert.throws(() => checkBaseUrl('file:///etc/passwd'), /https/);
    assert.throws(() => checkBaseUrl('not a url'), /not a URL/);
  });
});

describe('trust store', () => {
  it('adds, lists and removes exact repositories', async () => {
    const config = tempDir();
    const repo = tempDir();
    const store = await TrustStore.load(config, process.platform);
    assert.equal(store.isTrusted(repo), false);
    assert.equal(await store.add(repo, new Date('2026-01-01T00:00:00Z')), true);
    assert.equal(await store.add(repo, new Date()), false);
    const reloaded = await TrustStore.load(config, process.platform);
    assert.equal(reloaded.isTrusted(repo), true);
    assert.equal(reloaded.isTrusted(path.join(repo, 'sub')), false, 'subdirectories are not trusted');
    assert.equal(reloaded.list()[0]?.added, '2026-01-01T00:00:00.000Z');
    assert.equal(reloaded.trustedSince(repo), Date.UTC(2026, 0, 1));
    assert.equal(reloaded.trustedSince(path.join(repo, 'sub')), undefined);
    writeFileSync(path.join(config, 'trust.json'), JSON.stringify({ version: 1, repositories: [{ path: repo, added: 'a while ago' }] }));
    assert.equal((await TrustStore.load(config, process.platform)).trustedSince(repo), undefined, 'it does not say when');
    assert.equal(await reloaded.remove(repo), true);
    assert.equal(await reloaded.remove(repo), false);
    assert.equal((await TrustStore.load(config, process.platform)).isTrusted(repo), false);
  });

  it('refuses to trust a tree that contains the configuration directory', async () => {
    const home = tempDir();
    const config = path.join(home, '.config', 'hunterkai');
    mkdirSync(config, { recursive: true });
    const store = await TrustStore.load(config, process.platform);
    await assert.rejects(store.add(home, new Date()), /outside the tree/);
  });

  it('rejects a malformed trust file', async () => {
    const config = tempDir();
    writeFileSync(path.join(config, 'trust.json'), JSON.stringify({ version: 1, repositories: [{ path: 1 }] }));
    await assert.rejects(TrustStore.load(config, process.platform), UsageError);
    assert.ok(readFileSync(path.join(config, 'trust.json'), 'utf8').includes('"path":1'), 'the file is left as it was');
  });
});
