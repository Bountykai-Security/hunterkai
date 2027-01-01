/**
 * A scan the model starts reports the engine's progress as events, and says which scan it made
 * current when it ends; the re-scan after a fix reports progress too.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { droppedEventsNotice, EventHub, mergeChatEvents, type ChatEvent } from '../../src/chat/events.js';
import { EngineClient } from '../../src/engine/client.js';
import type { EngineSupervisor } from '../../src/engine/supervisor.js';
import { summaryOf } from '../support/app-fakes.js';
import { RepoEngine, eventsOf, flowFinding, openSession, writeFiles } from './support/chat-fakes.js';

const PROGRESS = [
  { phase: 'started' as const, done: 0, total: null },
  { phase: 'parse' as const, done: 3, total: 12 },
  { phase: 'taint' as const, done: 5, total: 5 },
  { phase: 'done' as const, done: 1, total: 1 },
];

function engineWithProgress(repo: string): RepoEngine {
  writeFiles(repo, { 'app/views.py': 'def search(q):\n    return q\n', 'app/db.py': 'def find(q):\n    run(q)\n' });
  const engine = new RepoEngine(repo, () => [
    flowFinding({ occurrence: 'hk1-00000000000000000000dddd', source: { path: 'app/views.py', line: 1 }, sink: { path: 'app/db.py', line: 2 } }),
  ]);
  engine.progress = PROGRESS;
  return engine;
}

describe('progress of a scan the model starts', () => {
  it('reports every step of the engine on the scan call, then which scan is now current, before the result', async () => {
    const steps = [{ calls: [{ name: 'scan' }] }, { text: 'Scanned.' }];
    const { session, events } = await openSession({ steps, engine: engineWithProgress });
    try {
      assert.equal((await session.send('Scan it.')).outcome, 'completed');
      const [call] = eventsOf(events, 'tool_call');
      const progress = eventsOf(events, 'tool_progress');
      assert.deepEqual(
        progress.map((p) => [p.phase, p.done, p.total]),
        PROGRESS.map((p) => [p.phase, p.done, p.total]),
      );
      assert.ok(progress.every((p) => p.name === 'scan' && p.callId === call?.callId && p.turnId === call.turnId));
      const [finished] = eventsOf(events, 'scan_finished');
      assert.equal(finished?.scanId, 's-repo-1');
      assert.equal(finished?.callId, call?.callId);
      assert.equal(finished?.summary.findings.total, 1);
      assert.equal(session.info.scanId, 's-repo-1');
      const order = events.map((e) => e.type).filter((type) => ['tool_call', 'tool_progress', 'scan_finished', 'tool_result'].includes(type));
      assert.deepEqual(order, ['tool_call', 'tool_progress', 'tool_progress', 'tool_progress', 'tool_progress', 'scan_finished', 'tool_result']);
    } finally {
      await session.close();
    }
  });

  it('tells the model what failed in a scan', async () => {
    const failure = 'The search for data flows failed, so only local rules were checked and findings may be missing.';
    const steps = [{ calls: [{ name: 'scan' }] }, { text: 'Scanned.' }];
    const engine = (repo: string): RepoEngine => {
      const incomplete = engineWithProgress(repo);
      incomplete.failures = [failure];
      return incomplete;
    };
    const { session, events, model } = await openSession({ steps, engine });
    try {
      await session.send('Scan it.');
      assert.deepEqual(eventsOf(events, 'scan_finished')[0]?.summary.failures, [failure]);
      assert.ok(JSON.stringify(model.requests.at(-1)?.messages).includes(failure));
    } finally {
      await session.close();
    }
  });

  it('reports no finished scan when the scan did not complete', async () => {
    const steps = [{ calls: [{ name: 'scan' }] }, { text: 'It failed.' }];
    const engine = (repo: string): RepoEngine => {
      const failing = engineWithProgress(repo);
      failing.scan = async (_params, options) => {
        options?.onProgress?.({ scan_id: 's-x', phase: 'parse', done: 1, total: 4 });
        throw new Error('the engine stopped');
      };
      return failing;
    };
    const { session, events } = await openSession({ steps, engine });
    try {
      await session.send('Scan it.');
      assert.equal(eventsOf(events, 'tool_progress').length, 1);
      assert.equal(eventsOf(events, 'scan_finished').length, 0);
      const [result] = eventsOf(events, 'tool_result');
      assert.equal(result?.ok, false);
      assert.equal(session.info.scanId, undefined);
    } finally {
      await session.close();
    }
  });

  it('keeps only the latest progress for a reader that falls behind', () => {
    const hub = new EventHub<ChatEvent>({ merge: mergeChatEvents, dropped: droppedEventsNotice });
    const reader = hub.reader();
    const progress = (done: number, callId = 'c1'): ChatEvent => ({ type: 'tool_progress', turnId: 't1', callId, name: 'scan', phase: 'parse', done, total: 100 });
    for (let done = 1; done <= 500; done++) hub.emit(progress(done));
    hub.emit(progress(1, 'c2'));
    hub.emit({ type: 'scan_progress', phase: 'parse', done: 1, total: 2 });
    hub.emit({ type: 'scan_progress', phase: 'parse', done: 2, total: 2 });
    hub.close();
    return (async () => {
      const seen: ChatEvent[] = [];
      for await (const event of reader) seen.push(event);
      assert.deepEqual(
        seen.map((e) => (e.type === 'tool_progress' ? `${e.callId}:${e.done}` : e.type === 'scan_progress' ? `rescan:${e.done}` : e.type)),
        ['c1:500', 'c2:1', 'rescan:2'],
      );
    })();
  });
});

describe('the time limit of a scan', () => {
  it('has no total limit, only an idle limit that any message from the engine resets', async () => {
    const seen: Array<{ method: string; options: Record<string, unknown> }> = [];
    const supervisor = {
      supports: () => true,
      gitProgram: async () => undefined,
      request: async (method: string, _params: unknown, options: Record<string, unknown>) => {
        seen.push({ method, options });
        return method === 'scan' ? { scan_id: 's-limit-1', summary: summaryOf([]) } : { scan_id: 's-limit-1', total: 0, offset: 0, findings: [] };
      },
    };
    const client = new EngineClient(supervisor as unknown as EngineSupervisor, { requestMs: 120_000, scanIdleMs: 300_000 });
    await client.scan({ root: '/work/project', config: {} });
    await client.findings({ scan_id: 's-limit-1' });
    const scan = seen.find((s) => s.method === 'scan')?.options;
    const findings = seen.find((s) => s.method === 'findings')?.options;
    assert.equal(scan?.timeoutMs, 0, 'a long scan is not cut at the ordinary request limit');
    assert.equal(scan?.idleTimeoutMs, 300_000);
    assert.equal(findings?.timeoutMs, 120_000, 'ordinary requests keep their limit');
  });
});
