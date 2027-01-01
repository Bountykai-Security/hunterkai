/**
 * Output that cannot be written. A reader that stops early (`hunterkai scan | head`) costs the rest
 * of the output and nothing else: every command still ends with its own exit status, so what reads
 * a report never turns a failed gate into one that passed. Any other write error, such as a full
 * disk, is an I/O error: status 3. Each case runs the real entry point in a process of its own.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { closeSync, existsSync, openSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { CLI_PATH, runCli, sampleRepo, tempDir, testHome, writeMockEngine } from './support/helpers.js';
import type { MockOptions } from './support/mock-engine.js';

const FAILURE = 'The search for data flows failed, so only local rules were checked and findings may be missing.';

/** The environment of a home whose engine is a mock with these options. */
function environment(options: MockOptions = {}): Record<string, string> {
  return testHome(writeMockEngine(tempDir(), options)).env;
}

/**
 * Run the CLI in a process of its own while nobody reads `closed`: the reader is gone before the
 * process writes anything. Its exit status, and what it wrote to the other stream.
 */
async function runWithoutReader(
  argv: string[],
  env: Record<string, string>,
  closed: 'stdout' | 'stderr',
): Promise<{ status: number | null; text: string }> {
  const child = spawn(process.execPath, [CLI_PATH, ...argv], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  child[closed].destroy();
  const chunks: Buffer[] = [];
  child[closed === 'stdout' ? 'stderr' : 'stdout'].on('data', (chunk: Buffer) => chunks.push(chunk));
  const [status] = (await once(child, 'close')) as [number | null];
  return { status, text: Buffer.concat(chunks).toString('utf8') };
}

describe('a reader that stops early', () => {
  it('leaves every command its exit status and the other stream its text', async () => {
    const repo = sampleRepo();
    const bundle = path.join(tempDir(), 'verify.json');
    assert.equal((await runCli(['scan', repo, '--bundle', bundle], { env: environment() })).code, 0);
    const verify = ['verify', bundle, '--path', repo];
    const verifyDifferences = [{ kind: 'file', subject: 'app/views.py', detail: 'an analysed file changed' }];
    const cases: Array<{ argv: string[]; engine: MockOptions; status: number }> = [
      { argv: ['scan', repo], engine: {}, status: 0 },
      { argv: ['scan', repo, '--fail-on', 'validated'], engine: {}, status: 0 },
      { argv: ['scan', repo, '--fail-on', 'candidate', '--format', 'json'], engine: {}, status: 1 },
      { argv: ['scan', repo], engine: { failures: [FAILURE] }, status: 3 },
      { argv: ['audit', repo, '--fail-on', 'candidate'], engine: {}, status: 1 },
      { argv: verify, engine: {}, status: 0 },
      { argv: verify, engine: { verifyDifferences }, status: 1 },
      { argv: verify, engine: { failures: [FAILURE] }, status: 3 },
    ];
    const expected: string[] = [];
    const ended: string[] = [];
    for (const { argv, engine, status } of cases) {
      const env = environment(engine);
      for (const closed of ['stdout', 'stderr'] as const) {
        const result = await runWithoutReader(argv, env, closed);
        const what = `${argv.join(' ')}, engine ${JSON.stringify(engine)}, ${closed} closed`;
        expected.push(`${status}: ${what}`);
        ended.push(`${result.status}: ${what}`);
        assert.doesNotMatch(result.text, /EPIPE|\n\s+at /, what);
        if (closed === 'stderr') assert.match(result.text, /^(HunterKai mock report\n|\{"scan_id":|verify: scan )/, what);
        else if (engine.failures) assert.ok(result.text.includes(`hunterkai: ${FAILURE}\n`), `${what}\n${result.text}`);
      }
    }
    assert.deepEqual(ended, expected);
  });

  it('ends the MCP server, although its standard input stays open', { timeout: 60_000 }, async (t) => {
    const child = spawn(process.execPath, [CLI_PATH, 'mcp'], { env: environment(), stdio: ['pipe', 'pipe', 'ignore'] });
    t.after(() => child.kill());
    child.stdout.destroy();
    const params = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test-host', version: '1.0.0' } };
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params })}\n`);
    const [status] = (await once(child, 'close')) as [number | null];
    assert.equal(status, 0);
  });
});

describe('an output stream on a full disk', { skip: !existsSync('/dev/full') && 'no /dev/full on this system' }, () => {
  it('ends the command with 3 and one line, whatever it found', async (t) => {
    const full = openSync('/dev/full', 'w');
    t.after(() => closeSync(full));
    const repo = sampleRepo();
    for (const argv of [['scan', repo], ['scan', repo, '--fail-on', 'candidate'], ['--help'], ['config', 'path']]) {
      const withoutOutput = spawn(process.execPath, [CLI_PATH, ...argv], { env: environment(), stdio: ['ignore', full, 'pipe'] });
      const chunks: Buffer[] = [];
      withoutOutput.stderr?.on('data', (chunk: Buffer) => chunks.push(chunk));
      const [status] = (await once(withoutOutput, 'close')) as [number | null];
      const text = Buffer.concat(chunks).toString('utf8');
      assert.equal(status, 3, `${argv.join(' ')}\n${text}`);
      assert.match(text, /^hunterkai: cannot write to standard output: ENOSPC: [^\n]*\n$/m, text);
      assert.doesNotMatch(text, /\n\s+at /, text);
    }
    const withoutMessages = spawn(process.execPath, [CLI_PATH, 'scan', repo], { env: environment(), stdio: ['ignore', 'ignore', full] });
    assert.deepEqual(await once(withoutMessages, 'close'), [3, null]);
  });
});
