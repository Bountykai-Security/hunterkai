/**
 * A chat session over an OpenAI-compatible server that rejects stream_options.include_usage: the
 * call succeeds after one retry, the user is told, and the cost is labelled as an upper bound.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type { FetchFn } from '../../src/byok/provider.js';
import { NO_STREAM_USAGE_NOTICE, OpenAiChatClient } from '../../src/chat/model/openai.js';
import { PRICE, chatModel, eventsOf, openSession } from './support/chat-fakes.js';

function stream(chunks: unknown[]): Response {
  const body = `${chunks.map((chunk) => `data: ${JSON.stringify(chunk)}\n\n`).join('')}data: [DONE]\n\n`;
  return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } });
}

/** A server that answers 400 to any request that holds stream_options, and never reports usage. */
function strictServer(): { fetch: FetchFn; bodies: Array<Record<string, unknown>> } {
  const bodies: Array<Record<string, unknown>> = [];
  const fetch: FetchFn = async (_url, init) => {
    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    bodies.push(body);
    if ('stream_options' in body) {
      return new Response('{"error":{"message":"Extra inputs are not permitted: stream_options"}}', {
        status: 400,
        headers: { 'content-type': 'application/json' },
      });
    }
    return stream([
      { choices: [{ index: 0, delta: { content: 'The scan found nothing.' } }] },
      { choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] },
    ]);
  };
  return { fetch, bodies };
}

describe('a server that rejects stream_options', () => {
  it('answers after one retry, says why, and labels the cost an upper bound', async () => {
    const { fetch, bodies } = strictServer();
    const client = new OpenAiChatClient({ apiKey: 'sk-proj-stream-usage-test-key-not-real', model: 'gpt-test', baseUrl: 'https://gateway.example.com/v1', fetch });
    const { session, events } = await openSession({ extra: { chatModel: chatModel(client, PRICE, false) } });
    try {
      const first = await session.send('Is anything wrong?');
      assert.equal(first.outcome, 'completed');
      assert.equal(first.text, 'The scan found nothing.');
      assert.equal(bodies.length, 2, 'one refused call and one retry');

      const notices = eventsOf(events, 'notice').map((n) => n.text);
      assert.deepEqual(notices, [NO_STREAM_USAGE_NOTICE]);
      assert.match(notices[0] ?? '', /shown as an upper bound, not a measurement/);

      const [cost] = eventsOf(events, 'cost');
      assert.equal(cost?.upperBound, true, 'the cost event says it is an upper bound');
      assert.equal(cost?.call.usage, null);
      assert.ok((cost?.call.micros ?? 0) > 0, 'a hosted model is booked at its worst case');
      const snapshot = session.cost;
      assert.equal(snapshot.callsWithoutUsage, 1);
      assert.equal(snapshot.upperBoundMicros, snapshot.spentMicros, 'everything spent so far is an upper bound');

      // The next message does not ask for usage again, so it is not refused first and says nothing more.
      const second = await session.send('And now?');
      assert.equal(second.outcome, 'completed');
      assert.equal(bodies.length, 3);
      assert.equal('stream_options' in (bodies[2] ?? {}), false);
      assert.equal(eventsOf(events, 'notice').length, 1);
      assert.equal(eventsOf(events, 'cost').at(-1)?.upperBound, true);
      assert.equal(session.cost.callsWithoutUsage, 2);
    } finally {
      await session.close();
    }
  });

  it('stays within the budget: an upper-bound booking counts against the cap', async () => {
    const { fetch } = strictServer();
    const client = new OpenAiChatClient({ apiKey: 'sk-proj-stream-usage-test-key-not-real', model: 'gpt-test', baseUrl: 'https://gateway.example.com/v1', fetch });
    const { session } = await openSession({ budgetUsd: 0.2, extra: { chatModel: chatModel(client, PRICE, false) } });
    try {
      let outcome = 'completed';
      for (let i = 0; i < 40 && outcome === 'completed'; i++) outcome = (await session.send(`question ${i}`)).outcome;
      assert.equal(outcome, 'budget', 'booked upper bounds eventually stop further calls');
      assert.ok(session.cost.spentMicros <= session.cost.budgetMicros, 'spend never exceeds the cap');
    } finally {
      await session.close();
    }
  });
});
