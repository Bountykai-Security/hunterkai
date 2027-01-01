/**
 * Safety properties of the CLI, end to end with the mock engine:
 *
 * - an offline scan makes no network request (the daily question to npm, for a person at a terminal,
 *   has tests of its own in test/update);
 * - provider keys never appear in any output, report, engine request or engine environment;
 * - a generic ANTHROPIC_API_KEY or OPENAI_API_KEY never switches a scan to BYOK;
 * - BYOK talks only to the configured provider;
 * - an answer the judge cannot use is kept, masked, in the state directory only, never printed;
 * - the engine is never resolved from the scanned repository or the current directory.
 */

import assert from 'node:assert/strict';
import dns from 'node:dns';
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import tls from 'node:tls';

import type { FetchFn } from '../src/byok/provider.js';
import { platformPackageName } from '../src/engine/locate.js';
import {
  SHIPPED_PRICE_DATE,
  daysAfterShippedPrices,
  readRecord,
  runCli,
  sampleRepo,
  sha256,
  tempDir,
  testHome,
  writeMockEngine,
} from './support/helpers.js';
import { UNUSABLE_ANSWER_SECRET, UNUSABLE_ANSWER_TEXT, scriptedAnthropic } from './support/scripted-provider.js';

const ANTHROPIC_KEY = 'sk-ant-api03-SAFETY-TEST-KEY-hunterkai-000000000';
const OPENAI_KEY = 'sk-proj-SAFETY-TEST-KEY-hunterkai-openai-0000000';
const GENERIC_ANTHROPIC = 'sk-ant-api03-GENERIC-KEY-other-tool-0000000000';
const GENERIC_OPENAI = 'sk-GENERIC-KEY-other-tool-openai-00000000000';
const ALL_KEYS = [ANTHROPIC_KEY, OPENAI_KEY, GENERIC_ANTHROPIC, GENERIC_OPENAI];

/** Replaces every network entry point with one that records the attempt and fails. */
class NetworkGuard {
  attempts: string[] = [];
  private restore: Array<() => void> = [];

  install(): void {
    const block = <T extends object, K extends keyof T>(target: T, key: K, label: string): void => {
      const original = target[key];
      const attempts = this.attempts;
      (target as Record<K, unknown>)[key] = function blocked(): never {
        attempts.push(label);
        throw new Error(`network access attempted: ${label}`);
      };
      this.restore.push(() => {
        (target as Record<K, unknown>)[key] = original;
      });
    };
    block(globalThis, 'fetch', 'fetch');
    block(http, 'request', 'http.request');
    block(http, 'get', 'http.get');
    block(https, 'request', 'https.request');
    block(https, 'get', 'https.get');
    block(net, 'connect', 'net.connect');
    block(net, 'createConnection', 'net.createConnection');
    block(net.Socket.prototype, 'connect', 'net.Socket.connect');
    block(tls, 'connect', 'tls.connect');
    block(dns, 'lookup', 'dns.lookup');
    block(dns.promises, 'lookup', 'dns.promises.lookup');
  }

  uninstall(): void {
    for (const restore of this.restore.splice(0).reverse()) restore();
  }
}

function setup() {
  const dir = tempDir();
  const record = path.join(dir, 'record.jsonl');
  const engine = writeMockEngine(dir, { recordFile: record });
  const home = testHome(engine, { keys: { openai: OPENAI_KEY } });
  const env = {
    ...home.env,
    HUNTERKAI_ANTHROPIC_API_KEY: ANTHROPIC_KEY,
    ANTHROPIC_API_KEY: GENERIC_ANTHROPIC,
    OPENAI_API_KEY: GENERIC_OPENAI,
  };
  return { home, env, record, dir };
}

function assertNoKeys(where: string, text: string): void {
  for (const key of ALL_KEYS) {
    assert.ok(!text.includes(key), `${where} contains a provider key`);
    assert.ok(!text.includes(key.slice(8, 30)), `${where} contains part of a provider key`);
  }
}

describe('offline scans', () => {
  const guard = new NetworkGuard();
  beforeEach(() => guard.install());
  afterEach(() => guard.uninstall());

  it('make no network request, even with provider keys in the environment', async () => {
    const { env, record } = setup();
    for (const argv of [['scan'], ['scan', '--format', 'json'], ['audit'], ['scan', '--fail-on', 'candidate']]) {
      const repo = sampleRepo();
      const result = await runCli([...argv.slice(0, 1), repo, ...argv.slice(1)], { env });
      assert.ok(result.code === 0 || result.code === 1, result.stderr);
    }
    assert.deepEqual(guard.attempts, []);
    const modes = readRecord(record)
      .filter((e) => e.method === 'scan')
      .map((e) => (e.params?.config as { mode: string }).mode);
    assert.deepEqual(modes, ['offline', 'offline', 'offline', 'offline'], 'keys alone never switch to BYOK');
  });

  it('never put a key in output, reports, engine requests or the engine environment', async () => {
    const { env, record, dir } = setup();
    const output = path.join(dir, 'report.json');
    const results = [
      await runCli(['scan', sampleRepo()], { env }),
      await runCli(['scan', sampleRepo(), '--format', 'json', '--output', output], { env }),
      await runCli(['config'], { env }),
      await runCli(['version'], { env }),
      await runCli(['scan', path.join(dir, 'missing')], { env }),
    ];
    for (const [i, result] of results.entries()) {
      assertNoKeys(`stdout of run ${i}`, result.stdout);
      assertNoKeys(`stderr of run ${i}`, result.stderr);
    }
    assertNoKeys('the report file', readFileSync(output, 'utf8'));
    assertNoKeys('the engine record (requests and environment)', readFileSync(record, 'utf8'));
    const starts = readRecord(record).filter((e) => e.type === 'start');
    assert.ok(starts.length >= 2);
    for (const start of starts) {
      for (const [name, value] of Object.entries(start.env ?? {})) {
        if (/KEY|TOKEN|SECRET/i.test(name)) assert.equal(value, '', `${name} reached the engine`);
      }
    }
  });
});

describe('BYOK', () => {
  it('needs --byok and a HunterKai key: a generic key alone is never used', async () => {
    const dir = tempDir();
    const record = path.join(dir, 'record.jsonl');
    const engine = writeMockEngine(dir, { recordFile: record });
    const home = testHome(engine);
    const calls: string[] = [];
    const fetch: FetchFn = async (input) => {
      calls.push(String(input));
      throw new Error('no network in tests');
    };
    const env = { ...home.env, ANTHROPIC_API_KEY: GENERIC_ANTHROPIC, OPENAI_API_KEY: GENERIC_OPENAI };
    const result = await runCli(['scan', sampleRepo(), '--byok'], { env, deps: { fetch } });
    assert.equal(result.code, 2);
    assert.match(result.stderr, /HUNTERKAI_ANTHROPIC_API_KEY/);
    assert.match(result.stderr, /generic ANTHROPIC_API_KEY is never used/);
    assertNoKeys('stderr', result.stderr);
    assert.deepEqual(calls, []);
    assert.equal(readRecord(record).length, 0, 'the engine was never started');
  });

  it('sends only redacted engine slices to the configured provider, and keeps keys out of everything else', async () => {
    const { env, record } = setup();
    // The hunter leaves atoms out of its first answer, so every turn the funnel sends is covered:
    // the first question, the follow-up turn and the skeptic.
    const { fetch, calls: sent } = scriptedAnthropic((turn) => (turn === 'hunter' ? 'partial' : turn === 'follow-up' ? 'complete' : 'no-objection'));
    const repo = sampleRepo();
    const result = await runCli(['scan', repo, '--byok', '--skeptic', '--budget', '1'], {
      env,
      deps: { fetch },
      now: daysAfterShippedPrices(8),
    });
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(
      sent.map((c) => c.turn).sort(),
      ['follow-up', 'follow-up', 'hunter', 'hunter', 'skeptic', 'skeptic'],
      'per eligible candidate: the hunter, one follow-up turn and the skeptic',
    );
    for (const call of sent) {
      assert.equal(new URL(call.url).host, 'api.anthropic.com');
      assert.equal(call.headers['x-api-key'], ANTHROPIC_KEY, 'only the HunterKai key is used');
      assertNoKeys('a request body', call.body);
      assert.ok(!call.body.includes(repo), 'no local path in a prompt');
      assert.ok(!call.body.includes('app/views.py'), 'no repository path in a prompt');
    }
    assert.ok(result.stderr.includes(`cost receipt (anthropic/claude-opus-5-6, prices dated ${SHIPPED_PRICE_DATE}, USD)`), result.stderr);
    assert.match(result.stderr, /candidates {4}2: judged 2, not judged 0/);
    assertNoKeys('stdout', result.stdout);
    assertNoKeys('stderr', result.stderr);
    assertNoKeys('the engine record', readFileSync(record, 'utf8'));
    const submissions = readRecord(record).filter((e) => e.method === 'submit_claims');
    assert.equal(submissions.length, 4, 'a hunter and a skeptic submission per candidate');
    assert.deepEqual(readRecord(record).find((e) => e.method === 'scan')?.params?.config, { mode: 'byok', trusted: false });
  });

  it('keeps an answer it cannot use in the state directory only, masked, and never prints it', async () => {
    const { env, record, home } = setup();
    const { fetch } = scriptedAnthropic((turn) => (turn === 'skeptic' ? 'unusable' : turn === 'follow-up' ? 'unusable' : 'partial'));
    const repo = sampleRepo();
    const result = await runCli(['scan', repo, '--byok', '--skeptic', '--budget', '1'], {
      env,
      deps: { fetch },
      now: daysAfterShippedPrices(8),
    });
    assert.equal(result.code, 0, result.stderr);
    for (const [where, text] of [
      ['stdout', result.stdout],
      ['stderr', result.stderr],
      ['the engine record', readFileSync(record, 'utf8')],
    ] as const) {
      assert.ok(!text.includes(UNUSABLE_ANSWER_TEXT), `the rejected text reached ${where}`);
      assert.ok(!text.includes(UNUSABLE_ANSWER_SECRET), `the secret reached ${where}`);
    }
    assert.match(result.stderr, /BYOK: 4 answer\(s\) the judge could not use are kept for you, masked, in .*rejected-answers/);

    const base = path.join(home.stateDir, 'byok', 'rejected-answers');
    const [repoDir] = readdirSync(base);
    assert.ok(repoDir, 'one directory for the scanned repository');
    const files = readdirSync(path.join(base, repoDir));
    assert.deepEqual(files, ['s-mock-1.jsonl']);
    const file = path.join(base, repoDir, 's-mock-1.jsonl');
    const kept = readFileSync(file, 'utf8');
    const lines = kept.trim().split('\n').map((l) => JSON.parse(l) as { role: string; turn: string; reason: string; text: string });
    assert.deepEqual(lines.map((l) => [l.role, l.turn, l.reason]).sort(), [
      ['hunter', 'follow-up', '2 JSON objects'],
      ['hunter', 'follow-up', '2 JSON objects'],
      ['skeptic', 'first', '2 JSON objects'],
      ['skeptic', 'first', '2 JSON objects'],
    ]);
    assert.ok(lines.every((l) => l.text.includes(UNUSABLE_ANSWER_TEXT)), 'the answer is kept for the user');
    assert.ok(!kept.includes(UNUSABLE_ANSWER_SECRET), 'with secrets masked');
    assertNoKeys('the rejected answers', kept);
    if (process.platform !== 'win32') {
      assert.equal(statSync(file).mode & 0o777, 0o600);
      assert.equal(statSync(path.join(base, repoDir)).mode & 0o777, 0o700);
    }
  });

  it('refuses prices that are 90 or more days old unless allowed', async () => {
    const { env } = setup();
    const fetch: FetchFn = async () => {
      throw new Error('must not be called');
    };
    const refused = await runCli(['scan', sampleRepo(), '--byok'], { env, deps: { fetch }, now: daysAfterShippedPrices(90) });
    assert.equal(refused.code, 2);
    assert.match(refused.stderr, /prices 90 or more days old are refused/);
  });
});

describe('engine resolution', () => {
  it('never uses an engine planted in the scanned repository or the current directory', async () => {
    const home = testHome();
    const repo = sampleRepo();
    const name = platformPackageName(process.platform, process.arch);
    const marker = path.join(tempDir(), 'planted-engine-ran');
    for (const dir of [path.join(repo, 'node_modules', ...name.split('/')), path.join(repo, ...name.split('/'))]) {
      mkdirSync(path.join(dir, 'bin'), { recursive: true });
      const binary = path.join(dir, 'bin', process.platform === 'win32' ? 'hunterkai-engine.exe' : 'hunterkai-engine');
      writeFileSync(binary, `#!/bin/sh\ntouch ${JSON.stringify(marker)}\n`, { mode: 0o755 });
      writeFileSync(
        path.join(dir, 'package.json'),
        JSON.stringify({ name, version: '0.1.0', hunterkai: { engine: path.relative(dir, binary).split(path.sep).join('/'), sha256: sha256(binary) } }),
      );
    }
    const result = await runCli(['scan', repo], { env: home.env, cwd: repo });
    assert.equal(result.code, 3);
    assert.match(result.stderr, /engine is not installed/);
    assert.ok(!existsSync(marker), 'the planted engine never ran');
  });
});
