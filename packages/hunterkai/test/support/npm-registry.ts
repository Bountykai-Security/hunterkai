/**
 * A registry on this computer that takes npm's place in the tests of the update notice. It works on
 * the bytes of the connection: it keeps every request as it arrived, and an answer can be anything.
 */

import { once } from 'node:events';
import { writeFileSync } from 'node:fs';
import { createServer, type AddressInfo, type Socket } from 'node:net';
import path from 'node:path';
import type { TestContext } from 'node:test';

import { tempDir } from './helpers.js';

/** Writes the answer to one request. */
export type Respond = (socket: Socket) => void;

/** A registry that listens until its test ends. */
export interface TestRegistry {
  /** The address of the package `hunterkai`, for `CliDeps.updateRegistry`. */
  readonly address: string;
  /** Every request, from its first byte on. */
  readonly requests: string[];
  /** How many connections there were, with a request or without. */
  readonly connections: () => number;
  /** How many of them are open. */
  readonly open: () => number;
  /** For `scanUntil` of the mock engine: the scan goes on until a whole request is here. */
  readonly asked: { readonly file: string; readonly text: string };
}

/** Start a registry that answers every request with `respond`. `onConnection` is called when somebody connects. */
export async function startRegistry(t: TestContext, respond: Respond, onConnection: () => void = () => undefined): Promise<TestRegistry> {
  const requests: string[] = [];
  const sockets = new Set<Socket>();
  const asked = { file: path.join(tempDir(), 'asked'), text: 'asked' };
  let connections = 0;
  const server = createServer((socket) => {
    connections += 1;
    onConnection();
    sockets.add(socket);
    let request = '';
    socket.on('error', () => undefined);
    socket.on('close', () => sockets.delete(socket));
    socket.on('data', (chunk) => {
      const isFirst = request === '';
      request += chunk.toString('latin1');
      if (isFirst) requests.push(request);
      else requests[requests.length - 1] = request;
      if (!request.endsWith('\r\n\r\n')) return;
      writeFileSync(asked.file, asked.text);
      respond(socket);
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.close();
    for (const socket of sockets) socket.destroy();
  });
  const { port } = server.address() as AddressInfo;
  return { address: `http://127.0.0.1:${port}/hunterkai`, requests, connections: () => connections, open: () => sockets.size, asked };
}

/** An answer with this body. */
export function answer(body: string, status = '200 OK', headers: readonly string[] = []): Respond {
  return (socket) => {
    const length = Buffer.byteLength(body);
    socket.end([`HTTP/1.1 ${status}`, ...headers, `Content-Length: ${length}`, 'Connection: close', '', body].join('\r\n'));
  };
}

/** The short description of the package `hunterkai`, as npm's registry gives it. */
export function description(latest: unknown, versions: Record<string, object> = {}): string {
  const all = { '0.1.0': {}, ...(typeof latest === 'string' ? { [latest]: {} } : {}), ...versions };
  return JSON.stringify({
    name: 'hunterkai',
    'dist-tags': { latest },
    versions: Object.fromEntries(Object.entries(all).map(([version, more]) => [version, { name: 'hunterkai', version, ...more }])),
    modified: '2026-01-01T00:00:00.000Z',
  });
}
