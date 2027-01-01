import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { describe, it } from 'node:test';

import { ProviderError } from '../../src/byok/provider.js';
import { EventHub, droppedEventsNotice, mergeChatEvents, type ChatEvent } from '../../src/chat/events.js';
import { ConsentStore, consentFile } from '../../src/chat/fix/consent.js';
import { MASK_OPEN, maskFileLines, maskLine } from '../../src/chat/fix/secret-mask.js';
import { excerptRanges, readSourceFile, type SourceFile } from '../../src/chat/fix/source-file.js';
import { HistoryStore, conversationFromRecords } from '../../src/chat/history.js';
import { chatLimits } from '../../src/chat/limits.js';
import { MISSING_RESULT_TEXT, normalizeConversation, selectWindow, type ChatMessage } from '../../src/chat/messages.js';
import { ChatMeter, isRefusal } from '../../src/chat/meter.js';
import { localModelPrice } from '../../src/chat/model/setup.js';
import { findingReferences, unknownReferences } from '../../src/chat/references.js';
import { redactor } from '../../src/redact.js';
import { tempDir } from '../support/helpers.js';
import { NOW, PRICE, writeFiles } from './support/chat-fakes.js';

const REGISTERED = 'sk-ant-api03-chat-parts-registered-key-0000';
redactor.add(REGISTERED);

async function sourceOf(rel: string, text: string): Promise<SourceFile> {
  const root = tempDir('hunterkai-parts-');
  writeFiles(root, { [rel]: text });
  const read = await readSourceFile(root, rel, process.platform);
  assert.ok(!('refused' in read));
  return read;
}

describe('secret masking', () => {
  it('masks credential assignments, URL passwords and registered keys, and leaves code alone', () => {
    const cases: Array<[string, string]> = [
      ['password = "hunter2-correct-horse"', 'hunter2-correct-horse'],
      ["  'api_key': 'abcd1234efgh5678',", 'abcd1234efgh5678'],
      ['API_TOKEN: str = "tok_live_9f8e7d6c5b4a"', 'tok_live_9f8e7d6c5b4a'],
      ['const clientSecret: string = `s3cr3t-value-here`;', 's3cr3t-value-here'],
      ['DATABASE_URL = "postgres://app:Sup3rS3cret@db.internal:5432/app"', 'Sup3rS3cret'],
      [`headers = {"x-api-key": key or "${REGISTERED}"}`, REGISTERED],
      ['Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345', 'abcdefghijklmnopqrstuvwxyz012345'],
    ];
    for (const [line, secret] of cases) {
      const masked = maskLine(line);
      assert.ok(!masked.text.includes(secret), `${line} -> ${masked.text}`);
      assert.ok(masked.count >= 1 && masked.text.includes(MASK_OPEN), line);
    }
    for (const code of ['token = request.headers.get("Authorization")', 'password = form.password.data', 'secret_name = "app"', 'x = compute(token)']) {
      assert.equal(maskLine(code).text, code, code);
    }
  });

  it('masks every line of a private-key block and the lines of engine secret findings, keeping indentation', () => {
    const lines = ['KEY = """', '-----BEGIN RSA PRIVATE KEY-----', 'MIIEowIBAAKCAQEA', '-----END RSA PRIVATE KEY-----', '"""', '    value = make()', 'after = 1'];
    const masked = maskFileLines(lines, new Set([5]));
    assert.equal(masked.lines[0], 'KEY = """');
    for (const i of [1, 2, 3]) assert.ok(masked.lines[i]?.startsWith(MASK_OPEN), masked.lines[i]);
    assert.equal(masked.lines[4], '"""');
    assert.ok(masked.lines[5]?.startsWith(`    ${MASK_OPEN}`));
    assert.equal(masked.lines[6], 'after = 1');
    assert.deepEqual(masked.counts, [0, 1, 1, 1, 0, 1, 0]);
  });

  it('masks a very long line whole and stays fast on hostile lines', () => {
    const started = performance.now();
    const long = `x = "${'a'.repeat(10_000)}"`;
    assert.ok(maskLine(long).text.startsWith(MASK_OPEN));
    for (const hostile of ['a='.repeat(1999), `token='${'a'.repeat(3990)}`, `"${'k'.repeat(80)}": "`.repeat(40), 'p://u:'.repeat(600)]) {
      maskLine(hostile);
    }
    maskFileLines(Array.from({ length: 20_000 }, (_v, i) => `password_${i} = "value-${i}-xxxxxxxx"`), new Set());
    assert.ok(performance.now() - started < 5000, `${performance.now() - started} ms`);
  });
});

describe('excerpt choice', () => {
  it('sends the enclosing Python function with its decorators', async () => {
    const file = await sourceOf(
      'app/views.py',
      ['import x', '', '@app.route("/a")', '@login_required', 'def view(request):', '    a = 1', '    b = run(a)', '    return b', '', 'def other():', '    pass', ''].join('\n'),
    );
    assert.deepEqual(excerptRanges(file, [7], 400), [{ start: 3, end: 8 }]);
  });

  it('sends the enclosing JavaScript function, arrow function or method', async () => {
    const file = await sourceOf(
      'src/server.js',
      [
        "const express = require('express');",
        'const app = express();',
        "app.get('/a', async (req, res) => {",
        '  const q = req.query.q;',
        '  res.send(run(q));',
        '});',
        '',
        'class Store {',
        '  async find(id) {',
        '    return this.db.query(id);',
        '  }',
        '}',
        '',
        'function helper(x) {',
        '  if (x) {',
        '    return x;',
        '  }',
        '}',
      ].join('\n'),
    );
    assert.deepEqual(excerptRanges(file, [5], 400), [{ start: 3, end: 6 }]);
    assert.deepEqual(excerptRanges(file, [10], 400), [{ start: 9, end: 11 }]);
    assert.deepEqual(excerptRanges(file, [16], 400), [{ start: 14, end: 18 }]);
  });

  it('falls back to windows, shrinks them to the line cap and ignores lines outside the file', async () => {
    const file = await sourceOf('lib/data.js', Array.from({ length: 300 }, (_v, i) => `const v${i} = ${i};`).join('\n'));
    assert.deepEqual(excerptRanges(file, [150], 400), [{ start: 130, end: 170 }]);
    const capped = excerptRanges(file, [20, 150, 280], 30);
    assert.ok(capped.reduce((n, r) => n + r.end - r.start + 1, 0) <= 30);
    assert.deepEqual(excerptRanges(file, [0, -3, 10_000], 400), []);
  });

  it('bounds the block search on hostile files', async () => {
    const file = await sourceOf('src/hostile.js', Array.from({ length: 4000 }, () => 'function f() {').join('\n'));
    const started = performance.now();
    excerptRanges(file, Array.from({ length: 64 }, (_v, i) => 3900 + i), 400);
    assert.ok(performance.now() - started < 3000);
  });
});

describe('conversation repair', () => {
  it('pairs every tool call with one result and drops results without a call', () => {
    const messages: ChatMessage[] = [
      { role: 'assistant', parts: [{ type: 'text', text: 'orphan answer' }] },
      { role: 'user', parts: [{ type: 'text', text: 'q1' }] },
      { role: 'assistant', parts: [{ type: 'tool_call', id: 'a', name: 'scan', input: {} }, { type: 'tool_call', id: 'b', name: 'coverage', input: {} }] },
      { role: 'user', parts: [{ type: 'tool_result', id: 'b', content: 'B', isError: false }, { type: 'tool_result', id: 'z', content: 'Z', isError: false }] },
      { role: 'user', parts: [{ type: 'text', text: '' }, { type: 'text', text: 'q2' }] },
      { role: 'assistant', parts: [{ type: 'tool_call', id: 'c', name: 'scan', input: {} }] },
    ];
    const repaired = normalizeConversation(messages);
    assert.deepEqual(repaired.map((m) => m.role), ['user', 'assistant', 'user', 'assistant', 'user']);
    assert.deepEqual(repaired[2]?.parts, [
      { type: 'tool_result', id: 'a', content: MISSING_RESULT_TEXT, isError: true },
      { type: 'tool_result', id: 'b', content: 'B', isError: false },
      { type: 'text', text: 'q2' },
    ]);
    assert.deepEqual(repaired[4]?.parts, [{ type: 'tool_result', id: 'c', content: MISSING_RESULT_TEXT, isError: true }]);
  });

  it('cuts a window only where a user turn starts', () => {
    const turn = (n: number): ChatMessage[] => [
      { role: 'user', parts: [{ type: 'text', text: `question ${n} ${'x'.repeat(100)}` }] },
      { role: 'assistant', parts: [{ type: 'tool_call', id: `c${n}`, name: 'scan', input: {} }] },
      { role: 'user', parts: [{ type: 'tool_result', id: `c${n}`, content: 'y'.repeat(100), isError: false }] },
      { role: 'assistant', parts: [{ type: 'text', text: 'answer' }] },
    ];
    const all = normalizeConversation([...turn(1), ...turn(2), ...turn(3)]);
    const window = selectWindow(all, 700);
    assert.equal(window[0]?.role, 'user');
    assert.ok(window[0]?.parts.every((p) => p.type === 'text'));
    assert.equal(window.length % 4, 0);
  });
});

describe('history store', () => {
  it('redacts every record, caps by records and bytes, and always keeps the newest turn', async () => {
    const state = tempDir('hunterkai-history-');
    const root = tempDir('hunterkai-history-repo-');
    const { store } = await HistoryStore.open(state, root, process.platform, { maxRecords: 5, maxBytes: 100_000 });
    const at = NOW.toISOString();
    for (let i = 0; i < 4; i++) {
      store.append({ kind: 'user', at, text: `q${i} ${REGISTERED}` });
      store.append({ kind: 'assistant', at, parts: [{ type: 'tool_call', id: `c${i}`, name: 'scan', input: { note: REGISTERED } }] });
      store.append({ kind: 'tool_results', at, results: [{ type: 'tool_result', id: `c${i}`, content: 'ok', isError: false }] });
    }
    const records = store.records();
    assert.deepEqual(records.map((r) => r.kind), ['user', 'assistant', 'tool_results']);
    assert.ok(!JSON.stringify(records).includes(REGISTERED));
    assert.deepEqual(conversationFromRecords(records).map((m) => m.role), ['user', 'assistant', 'user']);
    const big = await HistoryStore.open(state, tempDir(), process.platform, { maxRecords: 100, maxBytes: 2000 });
    big.store.append({ kind: 'user', at, text: 'x'.repeat(1500) });
    big.store.append({ kind: 'user', at, text: 'y'.repeat(1500) });
    assert.equal(big.store.records().length, 1);
    assert.ok((big.store.records()[0] as { text: string }).text.startsWith('y'));
  });

  it('ignores a damaged file and replaces it on the next save', async () => {
    const state = tempDir('hunterkai-history-');
    const root = tempDir('hunterkai-history-repo-');
    const first = await HistoryStore.open(state, root, process.platform);
    first.store.append({ kind: 'user', at: NOW.toISOString(), text: 'hello' });
    await first.store.save();
    const { historyFile } = await import('../../src/chat/history.js');
    writeFileSync(historyFile(state, root, process.platform), 'not json');
    const second = await HistoryStore.open(state, root, process.platform);
    assert.match(second.warning ?? '', /could not be read/);
    assert.equal(second.store.records().length, 0);
  });
});

describe('small parts', () => {
  it('rejects limits outside their ranges', () => {
    assert.equal(chatLimits().maxRounds, 8);
    assert.equal(chatLimits({ maxRounds: 3 }).maxRounds, 3);
    assert.throws(() => chatLimits({ maxRounds: 1.5 }), /whole number/);
    assert.throws(() => chatLimits({ maxToolOutputChars: 10 }), /from 1000/);
    assert.throws(() => chatLimits({ unknown: 1 } as never), /unknown chat limit/);
  });

  it('finds finding ids in text, at most twenty, and tells unknown ones', () => {
    assert.deepEqual(findingReferences('HK-0001, HK-0001 and hk1-0123456789abcdef01234567; not XHK-0002 or hk1-short'), ['HK-0001', 'hk1-0123456789abcdef01234567']);
    assert.equal(findingReferences(Array.from({ length: 50 }, (_v, i) => `HK-${1000 + i}`).join(' ')).length, 20);
    const known = { scanId: 's-1', complete: true, findings: [{ id: 'HK-0001', occurrence_id: 'hk1-000000000000000000000001' }] } as never;
    assert.deepEqual(unknownReferences(['HK-0001', 'hk1-000000000000000000000001', 'HK-0002'], known), ['HK-0002']);
  });

  it('delivers events past a faulty listener, merges deltas and tells a slow reader what it lost', async () => {
    const hub = new EventHub<ChatEvent>({ merge: mergeChatEvents, dropped: droppedEventsNotice, maxQueued: 3 });
    const seen: string[] = [];
    hub.subscribe(() => {
      throw new Error('faulty');
    });
    hub.subscribe((e) => seen.push(e.type));
    const reader = hub.reader();
    hub.emit({ type: 'text_delta', turnId: 't', text: 'a' });
    hub.emit({ type: 'text_delta', turnId: 't', text: 'b' });
    for (let i = 0; i < 5; i++) hub.emit({ type: 'notice', text: `n${i}` });
    hub.close();
    const read: ChatEvent[] = [];
    for await (const event of reader) read.push(event);
    assert.equal(seen.length, 7);
    assert.match((read[0] as { text: string }).text, /3 events were dropped/);
    assert.deepEqual(read.slice(1).map((e) => (e as { text: string }).text), ['n2', 'n3', 'n4']);
  });

  it('remembers consent per repository and destination, and ignores a damaged consent file', async () => {
    const config = tempDir('hunterkai-consent-');
    const store = await ConsentStore.load(config, process.platform);
    const destination = { provider: 'anthropic', endpoint: 'https://api.anthropic.com', model: 'claude-opus-5-5' };
    assert.equal(store.isRemembered('/repo/a', destination), false);
    await store.remember('/repo/a', destination, NOW);
    const reloaded = await ConsentStore.load(config, process.platform);
    assert.equal(reloaded.isRemembered('/repo/a', destination), true);
    assert.equal(reloaded.isRemembered('/repo/b', destination), false);
    assert.equal(reloaded.isRemembered('/repo/a', { ...destination, endpoint: 'https://proxy.example.com' }), false);
    writeFileSync(consentFile(config), '{"version": 1, "entries": "everything"}');
    assert.equal((await ConsentStore.load(config, process.platform)).isRemembered('/repo/a', destination), false);
  });

  it('meters calls: refuses what does not fit, releases unbilled failures and keeps possibly billed ones', () => {
    const meter = new ChatMeter({ provider: 'anthropic', model: 'm', local: false, price: PRICE }, 1_000_000);
    const worst = meter.worstCase(10_000, 1000);
    assert.ok(worst > 0 && meter.fits(worst));
    assert.equal(meter.fits(2_000_000), false);
    const tooBig = meter.reserve(2_000_000);
    assert.ok(isRefusal(tooBig) && /nothing was sent/.test(tooBig.message));
    const first = meter.reserve(worst);
    assert.ok(!isRefusal(first));
    assert.equal(meter.settleFailure(first, new ProviderError('rate_limited', '429')).micros, 0);
    const second = meter.reserve(worst);
    assert.ok(!isRefusal(second));
    const kept = meter.settleFailure(second, new ProviderError('network', 'reset'));
    assert.equal(kept.micros, worst);
    assert.equal(kept.upperBound, true);
    const snapshot = meter.snapshot();
    assert.equal(snapshot.spentMicros, worst);
    assert.equal(snapshot.reservedMicros, 0);
    assert.equal(snapshot.failedCalls, 2);

    const local = new ChatMeter({ provider: 'local', model: 'small', local: true, price: localModelPrice('small', NOW) }, 0);
    const reservation = local.reserve(local.worstCase(1_000_000, 100_000));
    assert.ok(!isRefusal(reservation));
    local.settle(reservation, { inputTokens: 500, outputTokens: 20, cacheReadTokens: 0, cacheWriteTokens: 0 });
    assert.equal(local.snapshot().spentMicros, 0);
    assert.equal(local.snapshot().tokens.input, 500);
  });
});
