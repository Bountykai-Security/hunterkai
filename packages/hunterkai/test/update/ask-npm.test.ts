/**
 * The program that asks npm, on its own: which address it asks, with which options, and which
 * server it believes. A module that is loaded first notes the request instead of sending it, so
 * nothing here reaches npm.
 */

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';

import { BUILD_ROOT, baseEnv, tempDir } from '../support/helpers.js';
import { answer, description, startRegistry } from '../support/npm-registry.js';

const PROGRAM = path.join(BUILD_ROOT, 'src', 'update', 'ask-npm.js');

/** Notes the first request and ends the process. */
const NOTE_REQUEST = `
import { writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { syncBuiltinESMExports } from 'node:module';
for (const module of [http, https]) {
  module.request = (address, options) => {
    writeFileSync(process.env.NOTE, JSON.stringify({ address: String(address), options }));
    process.exit(0);
  };
}
syncBuiltinESMExports();
`;

/** What the program would ask with these arguments, in a folder and an environment that name other registries. */
function wouldAsk(...args: string[]): unknown {
  const dir = tempDir();
  const note = path.join(dir, 'request.json');
  const first = path.join(dir, 'note-request.mjs');
  writeFileSync(first, NOTE_REQUEST);
  writeFileSync(path.join(dir, '.npmrc'), 'registry=https://registry.example/\n');
  const elsewhere = 'https://registry.example/';
  spawnSync(process.execPath, ['--import', pathToFileURL(first).href, PROGRAM, '0.1.0', ...args], {
    cwd: dir,
    env: { ...baseEnv(), NOTE: note, npm_config_registry: elsewhere, NPM_CONFIG_REGISTRY: elsewhere, HTTPS_PROXY: elsewhere, https_proxy: elsewhere },
  });
  return existsSync(note) ? JSON.parse(readFileSync(note, 'utf8')) : undefined;
}

/** A certificate for npm's registry that nobody else signed; `undefined` where openssl cannot make one. */
function selfSignedCertificate(): { key: string; cert: string } | undefined {
  const dir = tempDir();
  const files = ['-keyout', 'key.pem', '-out', 'certificate.pem'];
  const made = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=registry.npmjs.org', ...files], { cwd: dir });
  if (made.status !== 0) return undefined;
  const read = (file: string): string => readFileSync(path.join(dir, file), 'utf8');
  return { key: read('key.pem'), cert: read('certificate.pem') };
}

describe('the program that asks npm', () => {
  it("asks for the package at npm's public registry, whatever the folder and the environment say", () => {
    assert.deepEqual(wouldAsk(), {
      address: 'https://registry.npmjs.org/hunterkai',
      options: {
        agent: false,
        headers: { Accept: 'application/vnd.npm.install-v1+json', 'User-Agent': 'hunterkai' },
        rejectUnauthorized: true,
      },
    });
  });

  it('accepts no other address than one on this computer', () => {
    assert.ok(wouldAsk('http://127.0.0.1:9/hunterkai'));
    for (const address of [
      'https://registry.example/hunterkai',
      'http://127.0.0.1@registry.example/hunterkai',
      'http://127.0.0.1.registry.example/hunterkai',
      'http://localhost:9/hunterkai',
      'file:///etc/passwd',
      'not an address',
      '',
    ]) {
      assert.equal(wouldAsk(address), undefined, address);
    }
  });

  it('connects, and sends its request only when it is told to', async (t) => {
    const registry = await startRegistry(t, answer(description('0.1.0')));
    const child = spawn(process.execPath, [PROGRAM, '0.1.0', registry.address], { env: baseEnv(), stdio: ['pipe', 'pipe', 'inherit'] });
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    assert.equal((await lines.next()).value, 'connected');
    // A request that was not held back would arrive in this time.
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.deepEqual([registry.connections(), registry.requests], [1, []]);
    child.stdin.write('send\n');
    assert.equal((await lines.next()).value, '{"latest":"0.1.0"}');
    assert.equal(registry.requests.length, 1);
  });

  const certificate = selfSignedCertificate();

  it('sends nothing to a server that cannot prove who it is', { skip: certificate === undefined && 'needs openssl' }, async (t) => {
    let requests = 0;
    const server = createServer({ ...certificate }, (_request, response) => {
      requests += 1;
      response.end('{}');
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => server.close());
    const address = `https://127.0.0.1:${(server.address() as AddressInfo).port}/hunterkai`;
    const env = { ...baseEnv(), NODE_NO_WARNINGS: '1' };
    const child = spawn(process.execPath, [PROGRAM, '0.1.0', address], { env, stdio: ['pipe', 'pipe', 'inherit'] });
    child.stdin.on('error', () => undefined);
    child.stdin.write('send\n');
    let output = '';
    child.stdout.on('data', (chunk: Buffer) => (output += chunk.toString()));
    assert.deepEqual(await once(child, 'close'), [1, null]);
    assert.equal(output, '');
    assert.equal(requests, 0);
  });
});
