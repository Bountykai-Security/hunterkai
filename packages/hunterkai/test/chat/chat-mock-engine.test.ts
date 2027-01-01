import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';

import { EngineClient } from '../../src/engine/client.js';
import type { LaunchSpec } from '../../src/engine/locate.js';
import { EngineSupervisor } from '../../src/engine/supervisor.js';
import { readRecord, tempDir, withoutGit, writeMockEngine } from '../support/helpers.js';
import { eventsOf, openSession } from './support/chat-fakes.js';

function launch(engine: { path: string }): LaunchSpec {
  return {
    command: process.execPath,
    args: [engine.path, 'serve'],
    engine: { path: engine.path, realPath: engine.path, sha256: '', source: 'config' },
  };
}

describe('chat tools over the engine RPC', () => {
  it('answers every tool from the mock engine process and never writes through it', { timeout: 60_000 }, async () => {
    const dir = tempDir('hunterkai-chat-engine-');
    const recordFile = path.join(dir, 'record.jsonl');
    const held = 'Held for review: 1 finding of a rule (1 js.ssrf). `hunterkai scan --show plausible` lists them (in SARIF: --sarif-include plausible).';
    const engine = writeMockEngine(dir, { recordFile, notices: [held] });
    const supervisor = new EngineSupervisor({
      launch: launch(engine),
      stateDir: path.join(dir, 'state'),
      clientVersion: '0.1.0',
      env: process.env,
      platform: process.platform,
    });
    const client = new EngineClient(supervisor);
    const steps = [
      { calls: [{ name: 'scan' }] },
      { calls: [{ name: 'list_findings' }, { name: 'list_findings', input: { classes: ['ssrf'], path_prefix: 'src/' } }] },
      { calls: [{ name: 'explain', input: { id: 'HK-0002' } }, { name: 'get_code', input: { id: 'HK-0002' } }] },
      { calls: [{ name: 'get_code', input: { id: 'HK-0001' } }, { name: 'coverage' }, { name: 'fix_note', input: { id: 'HK-0002' } }] },
      { calls: [{ name: 'explain', input: { id: 'HK-0099' } }] },
      { text: 'HK-0002 and HK-0003 are candidates, not yet judged.' },
    ];
    const { session, events, repo } = await openSession({ engine: client, steps });
    try {
      const result = await session.send('Scan this repository and walk me through the flows.');
      assert.equal(result.outcome, 'completed');
      const results = eventsOf(events, 'tool_result');
      const byName = (name: string, index = 0): string => results.filter((r) => r.name === name)[index]?.output ?? '';
      assert.match(byName('scan'), /scan s-mock-1 finished \(audit mode/);
      assert.match(byName('scan'), /candidate, not yet judged: 2/);
      assert.equal(byName('scan').split(held).length, 2, byName('scan'));
      assert.match(byName('list_findings'), /HK-0001 {2}misuse present {2}medium {2}weak-crypto {2}app\/auth\.py:12/);
      assert.match(byName('list_findings'), /showing 1-4 of 4 matching finding\(s\) in scan s-mock-1/);
      assert.match(byName('list_findings', 1), /HK-0004 {2}Plausible {2}high {2}ssrf {2}src\/fetch\.js:22/);
      assert.match(byName('list_findings', 1), /of 1 matching/);
      assert.match(byName('explain'), /occurrence hk1-000000000000000000000002/);
      assert.match(byName('explain'), /source -> sink/);
      assert.match(byName('get_code'), /witness id w-HK-0002, redaction redact-v1/);
      assert.match(byName('get_code'), /<param:1>/);
      const misuse = results.filter((r) => r.name === 'get_code')[1];
      assert.equal(misuse?.ok, false);
      assert.match(misuse?.output ?? '', /only flow findings have a witness slice/);
      assert.match(byName('coverage'), /analysed 1 of 5 files/);
      assert.match(byName('fix_note'), /fix note "sql-injection" for HK-0002/);
      const unknown = results.filter((r) => r.name === 'explain')[1];
      assert.equal(unknown?.ok, false);
      assert.match(unknown?.output ?? '', /no finding with this id in scan s-mock-1/);
      assert.equal(eventsOf(events, 'ai_note').length, 0, 'every id the model cited is an engine finding');
    } finally {
      await session.close();
      await supervisor.shutdown();
    }
    const requests = readRecord(recordFile).filter((r) => r.type === 'request');
    const methods = requests.map((r) => r.method);
    assert.equal(methods[0], 'initialize');
    assert.ok(!methods.includes('submit_claims') && !methods.includes('report'), methods.join(', '));
    const scan = requests.find((r) => r.method === 'scan');
    assert.deepEqual(withoutGit(scan?.params), { root: repo, config: { mode: 'offline', trusted: false } });
    assert.ok(methods.filter((m) => m === 'slice').length === 2);
  });
});
