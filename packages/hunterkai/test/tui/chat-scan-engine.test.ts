/**
 * A scan the chat starts, end to end: the app's real services, a real chat session over a local
 * model stub, and the mock engine process. The engine's progress notifications reach the app's
 * chat events, and the app's own scans keep getting theirs afterwards.
 */

import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';

import type { FetchFn } from '../../src/byok/provider.js';
import { commandContext } from '../../src/commands/context.js';
import type { CliIo } from '../../src/io.js';
import type { ChatEvent } from '../../src/tui/chat-port.js';
import { engineServices } from '../../src/tui/engine-services.js';
import { EVERY_FEATURE } from '../support/app-fakes.js';
import { sampleRepo, tempDir, testHome, writeMockEngine } from '../support/helpers.js';

function sse(chunks: unknown[]): Response {
  const body = `${chunks.map((chunk) => `data: ${JSON.stringify(chunk)}\n\n`).join('')}data: [DONE]\n\n`;
  return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } });
}

/** A local model that asks for a scan, then answers. */
function scriptedLocalModel(): FetchFn {
  let calls = 0;
  return async () => {
    calls += 1;
    if (calls === 1) {
      return sse([
        { choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: 'call_1', type: 'function', function: { name: 'scan', arguments: '{}' } }] } }] },
        { choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }], usage: { prompt_tokens: 100, completion_tokens: 10 } },
      ]);
    }
    return sse([
      { choices: [{ index: 0, delta: { content: 'The scan is done.' } }] },
      { choices: [{ index: 0, delta: {}, finish_reason: 'stop' }], usage: { prompt_tokens: 200, completion_tokens: 12 } },
    ]);
  };
}

function setup() {
  const dir = tempDir('hunterkai-chat-scan-');
  const engine = writeMockEngine(dir, { progressSteps: 3 });
  const home = testHome(engine, { byok: { provider: 'openai', base_url: 'http://localhost:11434/v1', model: 'local-model' } });
  const repo = sampleRepo();
  const io: CliIo = {
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    env: home.env,
    cwd: repo,
    platform: process.platform,
    arch: process.arch,
    now: () => new Date(),
  };
  const app = engineServices(commandContext(io, { fetch: scriptedLocalModel() }), { features: EVERY_FEATURE });
  return { app, repo, home, dir };
}

describe('progress of a scan the chat starts', () => {
  it("passes the engine's progress notifications to the chat events, then names the scan it made", { timeout: 60_000 }, async () => {
    const { app, repo } = setup();
    const events: ChatEvent[] = [];
    const port = await app.openChat({ root: repo, mode: 'local', budgetUsd: 0 }, (event) => events.push(event));
    try {
      await port.send('Scan this folder.');
      const progress = events.filter((e): e is Extract<ChatEvent, { type: 'tool_progress' }> => e.type === 'tool_progress');
      const call = events.find((e): e is Extract<ChatEvent, { type: 'tool_call' }> => e.type === 'tool_call');
      assert.equal(call?.name, 'scan');
      assert.ok(progress.every((p) => p.id === call?.id), 'every step belongs to the scan call');
      assert.deepEqual(
        progress.map((p) => [p.phase, p.done, p.total]),
        [['started', 0, null], ['parse', 1, 3], ['parse', 2, 3], ['parse', 3, 3], ['done', 3, 3]],
      );
      const finished = events.find((e) => e.type === 'scan_finished');
      assert.ok(finished?.type === 'scan_finished');
      assert.equal(finished.scanId, 's-mock-1');
      assert.equal(finished.summary.findings.total, 4);
      const order = events.map((e) => e.type).filter((type) => ['tool_call', 'tool_progress', 'scan_finished', 'tool_result', 'turn_end'].includes(type));
      assert.deepEqual(order, ['tool_call', ...Array(5).fill('tool_progress'), 'scan_finished', 'tool_result', 'turn_end']);
      assert.ok(events.some((e) => e.type === 'assistant_done' && e.text === 'The scan is done.'));
    } finally {
      await port.close();
      await app.close();
    }
  });

  it("does not leave the chat's progress listener behind for the app's own scans", { timeout: 60_000 }, async () => {
    const { app, repo } = setup();
    const port = await app.openChat({ root: repo, mode: 'local', budgetUsd: 0 }, () => undefined);
    try {
      await port.send('Scan this folder.');
      const seen: string[] = [];
      const outcome = await app.scan({
        path: repo,
        audit: false,
        signal: new AbortController().signal,
        onProgress: (p) => seen.push(`${p.phase}:${p.done}`),
      });
      assert.equal(outcome.scanId, 's-mock-2');
      assert.deepEqual(seen, ['started:0', 'parse:1', 'parse:2', 'parse:3', 'done:3']);
    } finally {
      await port.close();
      await app.close();
    }
  });
});
