/**
 * A stand-in for a model provider on 127.0.0.1: it speaks the Anthropic Messages API over HTTP, so
 * a test sends real requests with the real `fetch` and sees what a scan does when the provider
 * refuses, delays or cuts its answers. Nothing leaves this machine, and no key is real.
 */

import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after } from 'node:test';

import { SKEPTIC_SYSTEM_PROMPT } from '../../src/byok/prompt.js';
import { completeAtoms } from './fake-provider.js';

/** One request the stand-in received. */
export interface StandInCall {
  /** The candidate the request is about, as its header names it. */
  candidate: string;
  turn: 'hunter' | 'follow-up' | 'skeptic';
  model: string;
  /** The key of the `x-api-key` header. */
  key: string;
  /** The first user message: the header and the slice. */
  firstUser: string;
}

/** One reply of the stand-in. */
export interface StandInReply {
  status: number;
  headers?: Record<string, string>;
  body: unknown;
}

/** What the stand-in replies to one request; `index` counts the requests from 0. */
export type StandInScript = (call: StandInCall, index: number) => StandInReply;

/** An answer with this text. `details` replaces fields of the message, for example `stop_reason`. */
export function answered(text: string, details: Record<string, unknown> = {}): StandInReply {
  return {
    status: 200,
    body: {
      content: [{ type: 'text', text }],
      stop_reason: 'end_turn',
      usage: { input_tokens: 500, output_tokens: 50 },
      ...details,
    },
  };
}

/** An answer that claims every load-bearing atom from the header of the request. */
export function agreed(call: StandInCall): StandInReply {
  return answered(JSON.stringify({ atoms: completeAtoms(call.firstUser) }));
}

/** An answer that declines the candidate. `details` replaces fields of the message. */
export function declined(details: Record<string, unknown> = {}): StandInReply {
  return answered(JSON.stringify({ atoms: [{ atom: 'decline', reason: 'not-a-vulnerability' }] }), details);
}

/** An error reply, in the shape of the provider's own errors. */
export function failed(status: number, type: string, message: string, headers: Record<string, string> = {}): StandInReply {
  return { status, headers, body: { type: 'error', error: { type, message } } };
}

/** The reply to a key the provider does not know. */
export const KEY_REFUSED = failed(401, 'authentication_error', 'invalid x-api-key');

const servers: Array<() => Promise<void>> = [];

after(async () => {
  for (const close of servers.splice(0)) await close();
});

/** The address of a provider that cannot be reached: a port of 127.0.0.1 on which nothing listens. */
export async function unreachableProvider(): Promise<string> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return `http://127.0.0.1:${port}`;
}

/** Start a stand-in that follows `script`; it is closed after the test file. */
export async function standInProvider(script: StandInScript): Promise<{ baseUrl: string; calls: StandInCall[] }> {
  const calls: StandInCall[] = [];
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        model: string;
        system: string;
        messages: Array<{ content: string }>;
      };
      const firstUser = body.messages[0]?.content ?? '';
      const call: StandInCall = {
        candidate: /^candidate: (.+)$/m.exec(firstUser)?.[1] ?? '',
        turn: body.system === SKEPTIC_SYSTEM_PROMPT ? 'skeptic' : body.messages.length > 1 ? 'follow-up' : 'hunter',
        model: body.model,
        key: String(request.headers['x-api-key'] ?? ''),
        firstUser,
      };
      calls.push(call);
      const reply = request.url === '/v1/messages' ? script(call, calls.length - 1) : failed(404, 'not_found_error', 'no such endpoint');
      response.writeHead(reply.status, { 'content-type': 'application/json', connection: 'close', ...reply.headers });
      response.end(JSON.stringify(reply.body));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  servers.push(
    () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  );
  return { baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, calls };
}
