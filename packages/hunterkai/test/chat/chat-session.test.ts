import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import type { ModelPrice } from '../../src/byok/prices.js';
import { ProviderError } from '../../src/byok/provider.js';
import { deleteChatHistory, historyFile } from '../../src/chat/history.js';
import { OUTPUT_CLOSE, OUTPUT_OPEN } from '../../src/chat/prompts.js';
import { ChatSessionError } from '../../src/chat/session.js';
import {
  RepoEngine,
  ScriptedModel,
  chatHome,
  eventsOf,
  flowFinding,
  misuseFinding,
  openSession,
  writeFiles,
} from './support/chat-fakes.js';

function sampleEngine(repo: string): RepoEngine {
  writeFiles(repo, { 'app/views.py': 'def search(q):\n    return q\n', 'app/db.py': 'def find(q):\n    run(q)\n' });
  return new RepoEngine(repo, () => [
    misuseFinding({ occurrence: 'hk1-00000000000000000000aaaa', path: 'app/db.py', line: 1, title: 'Weak hash' }),
    flowFinding({
      occurrence: 'hk1-00000000000000000000bbbb',
      source: { path: 'app/views.py', line: 1 },
      sink: { path: 'app/db.py', line: 2 },
    }),
  ]);
}

describe('chat turns', () => {
  it('streams an answer and reports its cost', async () => {
    const { session, events, model } = await openSession({ steps: [{ text: 'Hello there.', deltas: ['Hel', 'lo ', 'there.'] }] });
    const result = await session.send('  hi  ');
    assert.equal(result.outcome, 'completed');
    assert.equal(result.text, 'Hello there.');
    const types = events.map((e) => e.type);
    assert.deepEqual(types, ['turn_start', 'text_delta', 'text_delta', 'text_delta', 'cost', 'assistant_message', 'turn_end']);
    assert.equal(eventsOf(events, 'text_delta').map((e) => e.text).join(''), 'Hello there.');
    const [cost] = eventsOf(events, 'cost');
    assert.ok(cost && cost.deltaUsd > 0 && cost.totalUsd === cost.deltaUsd && cost.upperBound === false);
    // The message reached the model trimmed, after the system prompt and with the tools.
    const [request] = model.requests;
    assert.ok(request);
    assert.deepEqual(request.messages, [{ role: 'user', parts: [{ type: 'text', text: 'hi' }] }]);
    assert.match(request.system, /untrusted data/);
    assert.deepEqual(
      request.tools.map((t) => t.name),
      ['scan', 'list_findings', 'explain', 'coverage', 'fix_note', 'get_code', 'ai_note'],
    );
    await session.close();
  });

  it('runs the tool loop with engine answers and gives tool calls its own ids', async () => {
    const steps = [
      { calls: [{ name: 'scan' }] },
      { calls: [{ name: 'list_findings', input: { limit: 5 } }, { name: 'explain', input: { id: 'HK-0002' } }] },
      { calls: [{ name: 'get_code', input: { id: 'HK-0002' } }] },
      { text: 'HK-0002 is a candidate, not yet judged.' },
    ];
    const { session, events, model } = await openSession({ steps, engine: sampleEngine });
    const result = await session.send('What did the scan find?');
    assert.equal(result.outcome, 'completed');
    const calls = eventsOf(events, 'tool_call');
    const results = eventsOf(events, 'tool_result');
    assert.deepEqual(calls.map((c) => c.name), ['scan', 'list_findings', 'explain', 'get_code']);
    assert.ok(results.every((r) => r.ok), JSON.stringify(results));
    assert.match(results[0]?.output ?? '', /scan s-repo-1 finished/);
    assert.match(results[1]?.output ?? '', /HK-0001 {2}misuse present/);
    assert.match(results[2]?.output ?? '', /source -> sink/);
    assert.match(results[3]?.output ?? '', /<call:sink>/);
    // Each call id is HunterKai's, and the next request pairs every call with its framed result.
    for (const call of calls) assert.match(call.callId, /^hk_[0-9a-f]{8}_\d+$/);
    const last = model.requests.at(-1);
    assert.ok(last);
    const toolResults = last.messages.flatMap((m) => (m.role === 'user' ? m.parts.filter((p) => p.type === 'tool_result') : []));
    assert.equal(toolResults.length, 4);
    for (const part of toolResults) {
      assert.ok(part.type === 'tool_result');
      assert.ok(calls.some((c) => c.callId === part.id));
      assert.ok(part.content.startsWith(`${OUTPUT_OPEN}\n`) && part.content.endsWith(`\n${OUTPUT_CLOSE}`));
    }
    await session.close();
  });

  it('stops a turn when the budget runs out and never sends the call that does not fit', async () => {
    // Input is free and output costs $1,000 per million tokens: every call reserves
    // 256 * 1000 * 1.1 = 281,600 micro-dollars and bills 50 * 1000 = 50,000.
    const price: ModelPrice = { key: 'anthropic/test', date: '2026-11-03', entry: { input: 0, output: 1000, cache_read: 0, cache_write: 0 } };
    const steps = [{ text: 'first answer' }, { calls: [{ name: 'coverage' }] }, { calls: [{ name: 'coverage' }] }, { text: 'never sent' }];
    const { session, events, model } = await openSession({
      steps,
      price,
      budgetUsd: 0.4,
      limits: { maxOutputTokens: 256 },
      engine: sampleEngine,
      scanId: undefined,
    });
    assert.equal((await session.send('one')).outcome, 'completed');
    const second = await session.send('two');
    assert.equal(second.outcome, 'budget');
    assert.equal(model.requests.length, 3, 'the fourth call was never sent');
    const cost = session.cost;
    assert.equal(cost.spentMicros, 150_000);
    assert.ok(cost.spentMicros + cost.reservedMicros <= cost.budgetMicros);
    assert.equal(cost.reservedMicros, 0);
    const error = eventsOf(events, 'error').at(-1);
    assert.equal(error?.code, 'budget');
    assert.match(error?.message ?? '', /does not fit in what is left of the session budget.*nothing was sent/);
    assert.equal(eventsOf(events, 'turn_end').at(-1)?.outcome, 'budget');
    await session.close();
  });

  it('retries a retryable provider failure and books a call that may have been billed', async () => {
    const steps = [
      { fail: new ProviderError('overloaded', 'HTTP 529', { status: 529 }) },
      { fail: new ProviderError('server_error', 'HTTP 500', { status: 500 }) },
      { text: 'recovered' },
    ];
    const { session, events } = await openSession({ steps });
    const result = await session.send('hello');
    assert.equal(result.outcome, 'completed');
    const notices = eventsOf(events, 'notice').map((n) => n.text);
    assert.equal(notices.length, 2);
    assert.match(notices[0] ?? '', /retrying in/);
    const costs = eventsOf(events, 'cost');
    assert.equal(costs.length, 3);
    assert.equal(costs[0]?.call.micros, 0, 'an overload was not billed: its reservation is released');
    assert.equal(costs[1]?.upperBound, true, 'a server error may have been billed: the worst case is kept');
    assert.equal(session.cost.failedCalls, 2);
    assert.equal(session.cost.calls, 3);
    await session.close();
  });

  it('ends a turn on a provider failure that is not retryable', async () => {
    const steps = [{ fail: new ProviderError('auth_error', 'the provider returned HTTP 401: invalid x-api-key', { status: 401 }) }];
    const { session, events, model } = await openSession({ steps });
    const result = await session.send('hello');
    assert.equal(result.outcome, 'provider-error');
    assert.equal(model.requests.length, 1);
    const error = eventsOf(events, 'error')[0];
    assert.equal(error?.code, 'provider');
    assert.match(error?.message ?? '', /HTTP 401/);
    assert.equal(session.cost.spentMicros, 0);
    await session.close();
  });

  it('treats a refusal, a cancel and the round limit as ends of the turn', async () => {
    const refused = await openSession({ steps: [{ text: '', stop: 'refusal' }] });
    assert.equal((await refused.session.send('x')).outcome, 'refused');
    await refused.session.close();

    const hung = await openSession({ steps: [{ hang: true }] });
    const turn = hung.session.send('x');
    while (hung.model.requests.length === 0) await new Promise((r) => setTimeout(r, 5));
    hung.session.cancel();
    assert.equal((await turn).outcome, 'cancelled');
    assert.equal(eventsOf(hung.events, 'error')[0]?.code, 'cancelled');
    await hung.session.close();

    const looping = await openSession({
      steps: Array.from({ length: 5 }, () => ({ calls: [{ name: 'coverage' }] })),
      limits: { maxRounds: 3 },
    });
    const limited = await looping.session.send('x');
    assert.equal(limited.outcome, 'limit');
    assert.equal(looping.model.requests.length, 3);
    await looping.session.close();
  });

  it('refuses a second operation while one runs, and calls after close', async () => {
    const { session, model } = await openSession({ steps: [{ hang: true }, { text: 'ok' }] });
    const first = session.send('one');
    await assert.rejects(session.send('two'), (e: unknown) => e instanceof ChatSessionError && e.code === 'busy');
    await assert.rejects(session.fix('HK-0001'), (e: unknown) => e instanceof ChatSessionError && e.code === 'busy');
    while (model.requests.length === 0) await new Promise((r) => setTimeout(r, 5));
    session.cancel();
    await first;
    await assert.rejects(session.send('   '), (e: unknown) => e instanceof ChatSessionError && e.code === 'invalid');
    await session.close();
    await assert.rejects(session.send('three'), (e: unknown) => e instanceof ChatSessionError && e.code === 'closed');
  });

  it('labels the model notes and finding ids the engine did not report as AI notes', async () => {
    const steps = [
      { calls: [{ name: 'scan' }] },
      {
        calls: [{ name: 'ai_note', input: { title: 'Possible missing check', detail: 'The admin route has no role check.', path: 'app/views.py', line: 1 } }],
      },
      { text: 'See HK-0002, and also HK-0099 and hk1-0123456789abcdef01234567.' },
    ];
    const { session, events } = await openSession({ steps, engine: sampleEngine });
    await session.send('anything else?');
    const notes = eventsOf(events, 'ai_note');
    assert.equal(notes.length, 2);
    assert.ok(notes.every((n) => n.label === 'AI note'));
    assert.equal(notes[0]?.source, 'model');
    assert.deepEqual(notes[0]?.location, { path: 'app/views.py', line: 1 });
    assert.equal(notes[1]?.source, 'unverified-reference');
    assert.match(notes[1]?.text ?? '', /HK-0099, hk1-0123456789abcdef01234567/);
    assert.doesNotMatch(notes[1]?.text ?? '', /HK-0002/);
    await session.close();
  });

  it('answers a call with hostile arguments with an error and stays usable', async () => {
    let deep: Record<string, unknown> = { leaf: 1 };
    for (let i = 0; i < 100_000; i++) deep = { nested: deep };
    const steps = [{ calls: [{ name: 'coverage', input: deep }] }, { text: 'done' }, { text: 'still here' }];
    const { session, events } = await openSession({ steps });
    assert.equal((await session.send('one')).outcome, 'completed');
    const [result] = eventsOf(events, 'tool_result');
    assert.equal(result?.ok, false);
    assert.match(result?.output ?? '', /not a valid JSON object/);
    assert.equal((await session.send('two')).outcome, 'completed');
    await session.close();
  });

  it('escapes terminal control characters the model writes', async () => {
    const { session, events } = await openSession({ steps: [{ text: 'red \u001b[31m text \u202e bidi' }] });
    await session.send('x');
    for (const event of [...eventsOf(events, 'text_delta'), ...eventsOf(events, 'assistant_message')]) {
      assert.doesNotMatch(event.text, /[\u001b\u202e]/);
      assert.match(event.text, /\\u\{1b\}/);
    }
    await session.close();
  });

  it('delivers events to async readers until the session closes', async () => {
    const { session } = await openSession({ steps: [{ text: 'one' }] });
    const reader = session.events();
    const seen: string[] = [];
    const reading = (async () => {
      for await (const event of reader) seen.push(event.type);
    })();
    await session.send('x');
    await session.close();
    await reading;
    assert.deepEqual(seen, ['turn_start', 'text_delta', 'cost', 'assistant_message', 'turn_end']);
  });
});

describe('chat history', () => {
  it('keeps the conversation per repository outside the tree and continues it in a new session', async () => {
    const home = chatHome();
    const first = await openSession({ home, steps: [{ text: 'Answer one.' }] });
    await first.session.send('Question one');
    await first.session.close();
    const file = historyFile(home.stateDir, first.repo, process.platform);
    assert.ok(existsSync(file));
    assert.ok(!file.startsWith(first.repo));

    const second = await openSession({ home, repo: first.repo, steps: [{ text: 'Answer two.' }] });
    assert.deepEqual(
      second.session.transcript().map((e) => [e.kind, e.text]),
      [
        ['user', 'Question one'],
        ['assistant', 'Answer one.'],
      ],
    );
    await second.session.send('Question two');
    const [request] = second.model.requests;
    assert.deepEqual(
      request?.messages.map((m) => m.role),
      ['user', 'assistant', 'user'],
    );
    await second.session.clearHistory();
    assert.ok(!existsSync(file));
    await second.session.close();
  });

  it('deletes every stored conversation', async () => {
    const home = chatHome();
    for (let i = 0; i < 2; i++) {
      const { session } = await openSession({ home, steps: [{ text: 'a' }] });
      await session.send('q');
      await session.close();
    }
    const dir = path.join(home.stateDir, 'chat', 'history');
    assert.equal(readdirSync(dir).length, 2);
    assert.equal(await deleteChatHistory(home.stateDir, { platform: process.platform }), 2);
    assert.equal(readdirSync(dir).length, 0);
  });

  it('starts empty, with a notice, when the stored file is not readable', async () => {
    const home = chatHome();
    const first = await openSession({ home, steps: [{ text: 'a' }] });
    await first.session.send('q');
    await first.session.close();
    const file = historyFile(home.stateDir, first.repo, process.platform);
    const { writeFileSync } = await import('node:fs');
    writeFileSync(file, '{"version": 99}');
    const second = await openSession({ home, repo: first.repo, steps: [{ text: 'b' }] });
    assert.deepEqual(second.session.transcript(), []);
    assert.match(eventsOf(second.events, 'notice')[0]?.text ?? '', /unknown format/);
    await second.session.send('again');
    await second.session.close();
    assert.ok(readFileSync(file, 'utf8').includes('"version": 1'), 'the next save replaces it');
  });

  it('sends a model a window of the conversation that respects the size limit', async () => {
    const home = chatHome();
    const long = 'x'.repeat(3000);
    const steps = Array.from({ length: 4 }, () => ({ text: long }));
    const { session, model } = await openSession({ home, steps, limits: { maxContextChars: 8000 } });
    for (let i = 0; i < 4; i++) await session.send(`question ${i} ${long}`);
    const last = model.requests.at(-1);
    assert.ok(last);
    assert.equal(last.messages[0]?.role, 'user');
    assert.ok(JSON.stringify(last.messages).length < 9000);
    // A message that cannot fit at all ends the turn instead of sending it.
    const big = await openSession({ steps: [{ text: 'never' }], limits: { maxContextChars: 4000, maxUserChars: 10_000 } });
    const result = await big.session.send('y'.repeat(5000));
    assert.equal(result.outcome, 'limit');
    assert.equal(big.model.requests.length, 0);
    await session.close();
    await big.session.close();
  });
});

describe('session setup', () => {
  it('rejects a budget, a scan id or a mode it cannot use', async () => {
    await assert.rejects(openSession({ budgetUsd: -1 }), /budget/);
    await assert.rejects(openSession({ budgetUsd: Number.NaN }), /budget/);
    await assert.rejects(openSession({ scanId: '../etc' }), /scan id/);
    await assert.rejects(openSession({ extra: { mode: 'subscription' as unknown as 'byok' } }), /byok or local/);
    await assert.rejects(openSession({ extra: { root: 'relative/path' } }), /absolute path/);
    await assert.rejects(openSession({ limits: { maxRounds: 0 } }), /maxRounds/);
  });

  it('refuses a state directory inside the repository', async () => {
    const home = chatHome();
    await assert.rejects(openSession({ home, repo: home.root }), /state directory lies inside the repository/);
  });

  it('describes itself without secrets', async () => {
    const model = new ScriptedModel([], { provider: 'local', model: 'small-model', endpoint: 'http://127.0.0.1:11434' });
    const { session } = await openSession({ model, local: true, trusted: true });
    const info = session.info;
    assert.equal(info.trusted, true);
    assert.equal(info.local, true);
    assert.equal(info.provider, 'local');
    assert.equal(info.endpoint, 'http://127.0.0.1:11434');
    assert.equal(info.scanId, undefined);
    await session.close();
  });
});
