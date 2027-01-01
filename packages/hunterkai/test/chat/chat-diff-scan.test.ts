import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { EngineClient } from '../../src/engine/client.js';
import type { LaunchSpec } from '../../src/engine/locate.js';
import { EngineSupervisor } from '../../src/engine/supervisor.js';
import { outsidePolicyFile } from '../../src/policy.js';
import { readRecord, tempDir, withoutGit, writeMockEngine } from '../support/helpers.js';
import { chatHome, eventsOf, openSession } from './support/chat-fakes.js';

function launch(engine: { path: string }): LaunchSpec {
  return {
    command: process.execPath,
    args: [engine.path, 'serve'],
    engine: { path: engine.path, realPath: engine.path, sha256: '', source: 'config' },
  };
}

function mockEngine() {
  const dir = tempDir('hunterkai-chat-diff-');
  const recordFile = path.join(dir, 'record.jsonl');
  const engine = writeMockEngine(dir, { recordFile });
  const supervisor = new EngineSupervisor({
    launch: launch(engine),
    stateDir: path.join(dir, 'state'),
    clientVersion: '0.1.0',
    env: process.env,
    platform: process.platform,
  });
  const requests = () => readRecord(recordFile).filter((r) => r.type === 'request');
  return { client: new EngineClient(supervisor), supervisor, requests };
}

describe('scans the chat model starts', () => {
  it('run a diff scan against a Git base and list what it selected', { timeout: 60_000 }, async () => {
    const { client, supervisor, requests } = mockEngine();
    const steps = [
      { calls: [{ name: 'scan', input: { diff: 'origin/main' } }] },
      {
        calls: [
          { name: 'list_findings', input: { scope: 'selected' } },
          { name: 'list_findings', input: { scope: 'selected', path_prefix: 'app/' } },
          { name: 'list_findings', input: { scope: 'new', classes: ['ssrf'] } },
        ],
      },
      { text: 'HK-0002 is the finding the change touches.' },
    ];
    const { session, events } = await openSession({ engine: client, steps });
    try {
      const result = await session.send('What does my change add?');
      assert.equal(result.outcome, 'completed');
      const results = eventsOf(events, 'tool_result');
      const scan = results.find((r) => r.name === 'scan');
      assert.equal(scan?.ok, true, scan?.output);
      assert.match(scan?.output ?? '', /diff against origin\/main \(merge base aaaaaaaaaaaa\): 1 changed file; 1 finding\(s\) selected, 1 new/);
      assert.match(scan?.output ?? '', /list_findings with scope "selected"/);
      const lists = results.filter((r) => r.name === 'list_findings');
      assert.match(lists[0]?.output ?? '', /HK-0002 /);
      assert.match(lists[0]?.output ?? '', /showing 1-1 of 1 matching finding\(s\) in scan s-mock-1 \(scope selected\)/);
      assert.match(lists[1]?.output ?? '', /HK-0002 .*app\/db\.py/);
      assert.match(lists[1]?.output ?? '', /of 1 matching/);
      assert.match(lists[2]?.output ?? '', /no finding matches/);
    } finally {
      await session.close();
      await supervisor.shutdown();
    }
    const sent = requests();
    const scan = sent.find((r) => r.method === 'scan');
    const params = withoutGit(scan?.params) ?? {};
    assert.deepEqual(params.config, { mode: 'offline', trusted: false });
    const diff = params.diff as { base: string; git?: string };
    assert.equal(diff.base, 'origin/main');
    if (diff.git !== undefined) assert.ok(path.isAbsolute(diff.git), 'the Git program is named by absolute path');
    const scopes = sent.filter((r) => r.method === 'findings').map((r) => r.params?.scope);
    assert.ok(scopes.includes('selected') && scopes.includes('new'), JSON.stringify(scopes));
  });

  it('refuse a base Git would read as an option before anything reaches the engine', async () => {
    const steps = [
      { calls: [{ name: 'scan', input: { diff: '--output=/tmp/owned' } }] },
      { calls: [{ name: 'scan', input: { diff: 'main; rm -rf /' } }] },
      { calls: [{ name: 'scan', input: { diff: 'x'.repeat(257) } }] },
      { text: 'The scan could not start.' },
    ];
    const scans: unknown[] = [];
    const { session, events } = await openSession({
      steps,
      engine: (repo) => ({
        scan: async (params) => {
          scans.push(params);
          throw new Error(`no scan of ${repo} was expected`);
        },
        findings: async () => ({ scan_id: 's-x', total: 0, offset: 0, findings: [], tests_hidden: 0 }),
        explain: async () => {
          throw new Error('not expected');
        },
        coverage: async () => {
          throw new Error('not expected');
        },
        slice: async () => {
          throw new Error('not expected');
        },
      }),
    });
    try {
      await session.send('Scan against the base.');
      const results = eventsOf(events, 'tool_result').filter((r) => r.name === 'scan');
      assert.equal(results.length, 3);
      assert.match(results[0]?.output ?? '', /invalid arguments for scan: diff: the base revision cannot start with '-'/);
      assert.match(results[1]?.output ?? '', /cannot hold spaces or control characters/);
      assert.match(results[2]?.output ?? '', /invalid arguments for scan: diff/);
      for (const r of results) assert.equal(r.ok, false);
      assert.deepEqual(scans, []);
    } finally {
      await session.close();
    }
  });

  it('pass the route policy the user keeps outside the tree', { timeout: 60_000 }, async () => {
    const { client, supervisor, requests } = mockEngine();
    const home = chatHome();
    const repo = tempDir('hunterkai-chat-policy-repo-');
    const policy = outsidePolicyFile(home.configDir, repo, process.platform);
    mkdirSync(path.dirname(policy), { recursive: true });
    writeFileSync(policy, 'version: 1\nroutes: []\n');
    const steps = [{ calls: [{ name: 'scan' }] }, { text: 'Scanned.' }];
    const { session } = await openSession({ engine: client, steps, home, repo });
    try {
      assert.equal((await session.send('Scan it.')).outcome, 'completed');
    } finally {
      await session.close();
      await supervisor.shutdown();
    }
    const scan = requests().find((r) => r.method === 'scan');
    assert.deepEqual(withoutGit(scan?.params), { root: repo, config: { mode: 'offline', trusted: false, policy_file: policy } });
  });
});
