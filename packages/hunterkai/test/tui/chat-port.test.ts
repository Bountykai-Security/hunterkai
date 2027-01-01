import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { ChatEventRelay, adaptChatSession, normalizeChatEvent, type ChatEvent } from '../../src/tui/chat-port.js';
import { chatScript, scriptedSession, settle } from '../support/app-fakes.js';

describe('chat events', () => {
  it('accepts the documented event types in camelCase and snake_case', () => {
    assert.deepEqual(normalizeChatEvent({ type: 'assistant_delta', text: 'hi' }), { type: 'assistant_delta', text: 'hi' });
    assert.deepEqual(normalizeChatEvent({ type: 'cost', total_usd: 0.5 }), { type: 'cost', totalUsd: 0.5, upperBound: false });
    assert.deepEqual(normalizeChatEvent({ type: 'cost_update', deltaUsd: 0.1, cost_is_upper_bound: true }), {
      type: 'cost',
      deltaUsd: 0.1,
      upperBound: true,
    });
    assert.deepEqual(normalizeChatEvent({ type: 'tool_result', id: 'a', name: 'scan', isError: true, output: 'x' }), {
      type: 'tool_result',
      id: 'a',
      name: 'scan',
      ok: false,
      summary: 'x',
    });
    assert.deepEqual(normalizeChatEvent({ type: 'fix_proposal', proposal: { finding_id: 'HK-0001', unified_diff: '+a' } }), {
      type: 'fix_proposal',
      proposal: { findingId: 'HK-0001', diff: '+a' },
    });
    assert.deepEqual(normalizeChatEvent({ type: 'ai_note', note: 'n' }), { type: 'note', text: 'n' });
  });

  it('drops malformed and unknown events', () => {
    for (const raw of [null, 7, 'text', {}, { type: 'mystery' }, { type: 'cost', total_usd: -1 }, { type: 'cost', total_usd: Number.NaN }, { type: 'assistant_delta', text: 3 }, { type: 'fix_proposal', diff: 1 }]) {
      assert.equal(normalizeChatEvent(raw), undefined, JSON.stringify(raw));
    }
  });
});

describe('chat session adapter', () => {
  it('relays checked events and runs a fix through approve', async () => {
    const script = chatScript();
    const events: ChatEvent[] = [];
    const port = adaptChatSession(scriptedSession(script), (e) => events.push(e));
    await port.send('why?');
    assert.deepEqual(script.sent, ['why?']);
    assert.deepEqual(
      events.map((e) => e.type),
      ['assistant_delta', 'assistant_delta', 'tool_call', 'tool_result', 'cost', 'note', 'assistant_done'],
    );
    const proposal = await port.fix('HK-0002');
    assert.equal(proposal.findingId, 'HK-0002');
    assert.match(proposal.diff, /^--- a\/app\/db\.py/);
    assert.deepEqual(await proposal.apply(), { applied: true, rescan: 'fixed' });
    await assert.rejects(() => proposal.reject(), /already answered/);
    await port.close();
    assert.equal(script.closed, 1);
  });

  it('waits for a proposal that arrives as an event, and answers through the session', async () => {
    const listeners: Array<(e: unknown) => void> = [];
    const answers: unknown[] = [];
    const raw = {
      on(name: string, listener: (e: unknown) => void) {
        assert.equal(name, 'event');
        listeners.push(listener);
      },
      async send() {},
      async fix(id: string) {
        setTimeout(() => listeners.forEach((l) => l({ type: 'fix_proposal', finding_id: id, diff: '+fixed' })), 5);
      },
      async applyFix(id: string) {
        answers.push(['apply', id]);
        return { applied: true, still_present: true, detail: 're-scan done' };
      },
      async rejectFix(id: string) {
        answers.push(['reject', id]);
      },
    };
    const port = adaptChatSession(raw, () => undefined);
    const first = await port.fix('HK-0003');
    assert.equal(first.diff, '+fixed');
    assert.deepEqual(await first.apply(), { applied: true, rescan: 'still-present', detail: 're-scan done' });
    const second = await port.fix('HK-0003');
    await second.reject();
    assert.deepEqual(answers, [
      ['apply', 'HK-0003'],
      ['reject', 'HK-0003'],
    ]);
  });

  it('reads events from an async iterable stream', async () => {
    const raw = {
      events: (async function* () {
        yield { type: 'assistant_delta', text: 'streamed' };
        yield { type: 'unknown' };
      })(),
      async send() {},
      async fix() {
        return undefined;
      },
    };
    const events: ChatEvent[] = [];
    adaptChatSession(raw, (e) => events.push(e));
    await settle(10);
    assert.deepEqual(events, [{ type: 'assistant_delta', text: 'streamed' }]);
  });

  it('takes events from a relay given at creation, including early ones', () => {
    const relay = new ChatEventRelay();
    relay.emit({ type: 'note', text: 'early' });
    const events: ChatEvent[] = [];
    adaptChatSession({ async send() {}, async fix() {} }, (e) => events.push(e), relay);
    relay.emit({ type: 'error', message: 'later' });
    assert.deepEqual(events, [
      { type: 'note', text: 'early' },
      { type: 'error', message: 'later' },
    ]);
  });

  it('refuses objects that are not sessions', () => {
    assert.throws(() => adaptChatSession(undefined, () => undefined), /no session/);
    assert.throws(() => adaptChatSession({ send() {} }, () => undefined), /send and fix/);
    assert.throws(() => adaptChatSession({ send() {}, fix() {} }, () => undefined), /no event stream/);
  });

  it('fails a fix when no proposal comes', async () => {
    const port = adaptChatSession({ subscribe: () => () => undefined, async send() {}, async fix() {} }, () => undefined);
    await assert.rejects(() => port.fix('HK-0001'), /proposed no change/);
  });
});
