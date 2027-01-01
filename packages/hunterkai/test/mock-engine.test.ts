/**
 * The mock engine that other tests talk to, where a fault of it would look like a fault of
 * HunterKai: several of them can work in one state directory, none leaves a request unanswered, and
 * none is in the way of a file that HunterKai writes.
 */

import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it, type TestContext } from 'node:test';

import { minimalEngineEnv } from '../src/engine/env.js';
import { RpcConnection } from '../src/engine/rpc.js';
import { writeJsonAtomic } from '../src/file-system.js';
import { tempDir, writeMockEngine } from './support/helpers.js';
import type { MockOptions } from './support/mock-engine.js';

/** Start a mock engine that works in `stateDir` and ends with the test. The function this gives sends it a request. */
async function startMock(t: TestContext, stateDir: string, options: MockOptions = {}): Promise<(method: string, params: object) => Promise<unknown>> {
  const { path: engine } = writeMockEngine(tempDir(), { progressSteps: 0, ...options });
  const env = minimalEngineEnv(process.env, process.platform);
  const connection = RpcConnection.spawn({ command: process.execPath, args: [engine, 'serve'], cwd: stateDir, env });
  t.after(() => connection.kill());
  const ask = (method: string, params: object): Promise<unknown> => connection.request(method, params, { timeoutMs: 40_000 });
  await ask('initialize', { schema: '0.1', client: { name: 'test', version: '0' }, state_dir: stateDir });
  return ask;
}

describe('the mock engine', () => {
  it('answers every request when several scan at the same time in one state directory', async (t) => {
    const [stateDir, root] = [tempDir(), tempDir()];
    const mocks = await Promise.all(Array.from({ length: 4 }, () => startMock(t, stateDir)));
    const scans = mocks.map(async (ask) => {
      for (let scan = 0; scan < 100; scan++) {
        const { scan_id } = (await ask('scan', { root })) as { scan_id: string };
        await ask('findings', { scan_id });
      }
    });
    await Promise.all(scans);
  });

  it('answers a fault of its own like the bug of an engine, so a test that meets one fails at once', async (t) => {
    const ask = await startMock(t, tempDir());
    await assert.rejects(ask('verify', { bundle: path.join(tempDir(), 'missing') }), { code: -32603, kind: 'internal_error', message: /the mock engine failed: .*ENOENT/ });
  });

  it('lets HunterKai replace the file that a scan waits for', async (t) => {
    // Windows refuses to replace a file while somebody has it open, and HunterKai tries for a moment only.
    const stateDir = tempDir();
    const file = path.join(stateDir, 'awaited.json');
    const ask = await startMock(t, stateDir, { scanUntil: { file, text: 'enough' } });
    const scan = ask('scan', { root: tempDir() });
    for (let times = 0; times < 300; times++) await writeJsonAtomic(file, { times });
    await writeJsonAtomic(file, 'enough');
    await scan;
  });
});
