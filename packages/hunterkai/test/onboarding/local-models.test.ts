import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { LOCAL_SERVERS, checkLocalUrl, parseModelList, probeLocalServer, probeLocalServers } from '../../src/onboarding/local-models.js';
import type { FetchFn } from '../../src/byok/provider.js';
import { hangUntilAborted } from '../support/fake-provider.js';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

describe('local model servers', () => {
  it('knows only loopback addresses', () => {
    for (const server of LOCAL_SERVERS) {
      const checked = checkLocalUrl(server.baseUrl);
      assert.ok('url' in checked, server.baseUrl);
      assert.match(server.baseUrl, /^http:\/\/localhost:\d+\/v1$/);
    }
    assert.deepEqual(LOCAL_SERVERS.map((s) => s.baseUrl), ['http://localhost:11434/v1', 'http://localhost:1234/v1']);
  });

  it('accepts only local http(s) addresses without credentials', () => {
    assert.deepEqual(checkLocalUrl(' http://127.0.0.1:8080/v1/ '), { url: 'http://127.0.0.1:8080/v1' });
    assert.ok('url' in checkLocalUrl('http://[::1]:9000/v1'));
    for (const bad of ['http://example.com/v1', 'http://10.0.0.2/v1', 'ftp://localhost/', 'http://user:pw@localhost/v1', 'http://localhost/v1?x=1', 'not a url']) {
      assert.ok('error' in checkLocalUrl(bad), bad);
    }
  });

  it('reads model ids, sorted, escaped and without odd entries', () => {
    assert.deepEqual(
      parseModelList({ data: [{ id: 'b-model' }, { id: 'a-model' }, { id: 'a-model' }, { id: 'has space' }, { id: '\u001b[31mred' }, { id: 7 }, null] }),
      ['a-model', 'b-model'],
    );
    assert.deepEqual(parseModelList({ models: [] }), []);
    assert.deepEqual(parseModelList('nope'), []);
  });

  it('asks each server once, with GET on its model list, and nothing else', async () => {
    const seen: string[] = [];
    const fetchFn: FetchFn = async (input, init) => {
      seen.push(`${init?.method ?? 'GET'} ${String(input)}`);
      if (String(input).includes('11434')) return jsonResponse({ data: [{ id: 'llama3:8b' }] });
      throw new TypeError('fetch failed');
    };
    const probes = await probeLocalServers(fetchFn);
    assert.deepEqual(seen.sort(), ['GET http://localhost:11434/v1/models', 'GET http://localhost:1234/v1/models']);
    assert.deepEqual(probes[0], { server: LOCAL_SERVERS[0], reachable: true, models: ['llama3:8b'] });
    assert.equal(probes[1]?.reachable, false);
    assert.match(probes[1]?.reachable === false ? probes[1].reason : '', /not running/);
  });

  it('gives up on a slow, failing, oversized or garbled answer', async () => {
    const server = LOCAL_SERVERS[0]!;
    const slow: FetchFn = (_input, init) =>
      hangUntilAborted<Response>(init?.signal ?? undefined, () => Object.assign(new Error('timed out'), { name: 'TimeoutError' }));
    const timedOut = await probeLocalServer(server, slow, 20);
    assert.deepEqual(timedOut.reachable === false && timedOut.reason, 'no answer in time');

    const failing = await probeLocalServer(server, async () => jsonResponse({}, 500));
    assert.match(failing.reachable === false ? failing.reason : '', /HTTP status 500/);

    const huge = await probeLocalServer(server, async () => new Response('x'.repeat(600 * 1024)));
    assert.match(huge.reachable === false ? huge.reason : '', /not with a readable model list/);

    const garbled = await probeLocalServer(server, async () => new Response('<html>'));
    assert.match(garbled.reachable === false ? garbled.reason : '', /not with a readable model list/);
  });
});
