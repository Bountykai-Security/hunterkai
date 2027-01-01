/**
 * The app's real services for diff scans, the route inventory and the route policy, over the mock
 * engine: the same base checks, Git and policy files as the commands, and an acceptance refused
 * under an agent host's marker.
 */

import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';

import { commandContext } from '../../src/commands/context.js';
import { UsageError } from '../../src/errors.js';
import type { CliIo } from '../../src/io.js';
import { canonicalPath } from '../../src/paths.js';
import { acceptancePath, outsidePolicyFile } from '../../src/policy.js';
import { engineServices } from '../../src/tui/engine-services.js';
import { HOLDS_RECORDS } from '../../src/tui/scan-words.js';
import { finding } from '../handover/support/handover-fakes.js';
import { readRecord, sampleRepo, tempDir, testHome, withoutGit, writeMockEngine } from '../support/helpers.js';
import type { MockOptions } from '../support/mock-engine.js';

const NOW = new Date('2026-11-29T10:00:00.000Z');

function services(extraEnv: Record<string, string> = {}, userHome?: string, options: MockOptions = {}) {
  const dir = tempDir('hunterkai-app-routes-');
  const recordFile = path.join(dir, 'record.jsonl');
  const engine = writeMockEngine(dir, { recordFile, ...options });
  const home = testHome(engine);
  const io: CliIo = {
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    env: { ...home.env, ...extraEnv },
    cwd: tempDir('hunterkai-app-folder-'),
    platform: process.platform,
    arch: process.arch,
    now: () => NOW,
  };
  const requests = (method: string) => readRecord(recordFile).filter((r) => r.type === 'request' && r.method === method);
  return { home, requests, app: engineServices(commandContext(io, userHome === undefined ? {} : { home: userHome })) };
}

const noProgress = (): void => undefined;

describe('the app services for diff scans and routes', () => {
  it('run a diff scan with the Git base and load only the selected findings', async () => {
    const { app, requests } = services();
    const repo = sampleRepo();
    try {
      const outcome = await app.scan({ path: repo, audit: false, diff: 'origin/main', onProgress: noProgress, signal: new AbortController().signal });
      assert.equal(outcome.summary?.diff?.base, 'origin/main');
      const [scan] = requests('scan');
      const diff = withoutGit(scan?.params)?.diff as { base: string; git?: string };
      assert.equal(diff.base, 'origin/main');
      if (diff.git !== undefined) assert.ok(path.isAbsolute(diff.git));
      const selected = await app.findings(outcome.scanId, true);
      assert.deepEqual(selected.findings.map((f) => f.id), ['HK-0002']);
      assert.equal(requests('findings').at(-1)?.params?.scope, 'selected');
      await assert.rejects(
        app.scan({ path: repo, audit: false, diff: '-x', onProgress: noProgress, signal: new AbortController().signal }),
        (error: unknown) => error instanceof UsageError && /cannot start with '-'/.test(error.message),
      );
      assert.equal(requests('scan').length, 1, 'a refused base never reaches the engine');
    } finally {
      await app.close();
    }
  });

  it('scan a folder below the home directory by its short name', async () => {
    const userHome = canonicalPath(tempDir('hunterkai-user-home-'));
    mkdirSync(path.join(userHome, 'my shop'));
    const { app } = services({}, userHome);
    const scan = (typed: string) => app.scan({ path: typed, audit: false, onProgress: noProgress, signal: new AbortController().signal });
    try {
      assert.equal((await scan('~/my shop')).root, path.join(userHome, 'my shop'));
      assert.equal((await scan('~')).root, userHome);
      await assert.rejects(scan('~other'), /~other does not exist/);
    } finally {
      await app.close();
    }
  });

  it('still know of a scan that is over what its counts do not say', async () => {
    const found = finding(1, [['source', 'app/views.py', 1, 'q'], ['sink', 'app/views.py', 2, 'run(q)']]);
    const failure = 'The search for data flows failed, so only local rules were checked and findings may be missing.';
    const { app } = services({}, undefined, {
      timedScans: true,
      failures: [failure],
      testFindings: [{ ...found, id: 'HK-0101', scope: 'test' }, { ...found, id: 'HK-0102', scope: 'test' }],
      scans: [
        {
          findings: [found],
          config: [{ path: '.hunterkai/dismissals.json', state: 'lapsed-cone-changed' }],
          frameworks: [{ name: 'Koa', family: 'js', modelled: false }],
        },
      ],
    });
    const repo = sampleRepo();
    try {
      await app.scan({ path: repo, audit: false, onProgress: noProgress, signal: new AbortController().signal });
      const { scanId = '', summary } = (await app.earlierScan(repo)) ?? {};
      assert.equal(summary, undefined);
      const { failures, notices, lapsed } = await app.reading(scanId);
      assert.deepEqual(failures, [failure]);
      assert.deepEqual(notices, [
        failure,
        'Request data entering through Koa is not followed, so flows from those requests are not checked.',
      ]);
      assert.equal(lapsed, 1);
      const list = await app.findings(scanId);
      assert.deepEqual([list.total, list.inTests], [1, 2]);
    } finally {
      await app.close();
    }
  });

  it('say before a scan that a folder holds the records of HunterKai, and what to do instead', async () => {
    const { app, home, requests } = services();
    const repo = sampleRepo();
    try {
      assert.equal((await app.repository(repo)).holdsRecords, false);
      assert.equal((await app.repository(home.root)).holdsRecords, true);
      for (const audit of [false, true]) {
        await assert.rejects(
          app.scan({ path: home.root, audit, onProgress: noProgress, signal: new AbortController().signal }),
          (error: unknown) => error instanceof UsageError && error.message === HOLDS_RECORDS,
        );
      }
      assert.equal(requests('scan').length, 0);
    } finally {
      await app.close();
    }
  });

  it('page through the route inventory read-only', async () => {
    const { app, requests } = services();
    try {
      const outcome = await app.scan({ path: sampleRepo(), audit: false, onProgress: noProgress, signal: new AbortController().signal });
      const page = await app.routes(outcome.scanId, 20, 20, 200);
      assert.equal(page.offset, 20);
      assert.equal(page.routes[0]?.path, '/notes/<int:pk>');
      assert.deepEqual(requests('inventory')[0]?.params, { scan_id: outcome.scanId, offset: 20, limit: 20, pointers: 200, max_chars: 1000 });
    } finally {
      await app.close();
    }
  });
});

describe('the app services for the route policy', () => {
  it('draft the policy of an untrusted repository outside it, and replace it only when asked', async () => {
    const { app, home } = services();
    const repo = sampleRepo();
    try {
      const file = outsidePolicyFile(home.configDir, repo, process.platform);
      const before = await app.policyStatus(repo, false);
      assert.equal(before.outside, true);
      assert.equal(before.trusted, false);
      assert.equal(before.check.policy.state, 'none');
      assert.ok(before.file.endsWith('policy.yaml'));
      const outcome = await app.scan({ path: repo, audit: false, onProgress: noProgress, signal: new AbortController().signal });
      const written = await app.writePolicyDraft(repo, outcome.scanId, { outside: false, replace: false });
      assert.equal(written.outside, true);
      assert.equal(written.rules, 2);
      assert.match(readFileSync(file, 'utf8'), /^draft: true$/m);
      assert.equal((await app.policyStatus(repo, false)).check.policy.state, 'draft');
      await assert.rejects(app.writePolicyDraft(repo, outcome.scanId, { outside: false, replace: false }), /already exists/);
      writeFileSync(file, 'version: 1\n');
      await app.writePolicyDraft(repo, outcome.scanId, { outside: false, replace: true });
      assert.match(readFileSync(file, 'utf8'), /^draft: true$/m);
      assert.ok(!existsSync(path.join(repo, '.hunterkai')), 'nothing is written into an untrusted repository');
    } finally {
      await app.close();
    }
  });

  it('write the acceptance record of the reviewed hash, and the engine judges it', async () => {
    const { app, home } = services();
    const repo = sampleRepo();
    try {
      const outcome = await app.scan({ path: repo, audit: false, onProgress: noProgress, signal: new AbortController().signal });
      await app.writePolicyDraft(repo, outcome.scanId, { outside: false, replace: false });
      const file = outsidePolicyFile(home.configDir, repo, process.platform);
      writeFileSync(file, readFileSync(file, 'utf8').replace(/^draft: true\n/m, ''));
      const review = await app.policyStatus(repo, false);
      assert.equal(review.check.policy.state, 'unaccepted');
      const hash = review.check.policy.hash ?? '';
      assert.ok(app.policyAcceptor().length > 0);
      const accepted = await app.acceptPolicy(repo, hash, false);
      assert.equal(accepted.check.policy.state, 'accepted');
      const record = JSON.parse(readFileSync(acceptancePath(file), 'utf8')) as Record<string, unknown>;
      assert.equal(record.policy_hash, hash);
      assert.equal(record.accepted_at, NOW.toISOString());
      // A hash that is not the engine's is never written.
      await assert.rejects(app.acceptPolicy(repo, 'blake3-nothex', false), /hash/);
    } finally {
      await app.close();
    }
  });

  it('refuse an acceptance under an agent host, before anything is written', async () => {
    const { app, home, requests } = services({ CLAUDECODE: '1' });
    const repo = sampleRepo();
    try {
      assert.throws(() => app.policyAcceptor(), /CLAUDECODE is set: an agent host runs this app/);
      await assert.rejects(app.acceptPolicy(repo, `blake3-${'0'.repeat(64)}`, false), /a person's decision/);
      assert.ok(!existsSync(acceptancePath(outsidePolicyFile(home.configDir, repo, process.platform))));
      assert.equal(requests('policy_check').length, 0);
    } finally {
      await app.close();
    }
  });
});
