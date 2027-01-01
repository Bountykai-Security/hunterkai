/**
 * The rejected-answer store: masked, cut, capped, private, and pruned to the newest scans.
 */

import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, readdirSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  MAX_KEPT_ANSWER_BYTES,
  MAX_KEPT_SCANS,
  MAX_REJECTED_FILE_BYTES,
  RejectedAnswerStore,
  rejectedAnswersDir,
  type RejectedAnswer,
} from '../src/byok/rejected.js';
import { tempDir } from './support/helpers.js';

const ROOT = '/work/project';

function answer(text: string, overrides: Partial<RejectedAnswer> = {}): RejectedAnswer {
  return { id: 'HK-0001', role: 'hunter', turn: 'first', reason: 'no JSON object', stopReason: 'end_turn', text, ...overrides };
}

function store(stateDir: string, scanId = 's-1f3a5c7e9b2d4f60'): RejectedAnswerStore {
  return new RejectedAnswerStore({ stateDir, root: ROOT, platform: 'linux', scanId });
}

function lines(file: string): Array<Record<string, unknown>> {
  return readFileSync(file, 'utf8')
    .trim()
    .split('\n')
    .map((l) => JSON.parse(l) as Record<string, unknown>);
}

describe('rejected-answer store', () => {
  it('writes nothing when every answer was used', async () => {
    const state = tempDir();
    assert.equal(await store(state).save(), undefined);
    assert.deepEqual(readdirSync(state), []);
  });

  it('keeps each answer masked, with why it was not used, under the repository and scan', async () => {
    const state = tempDir();
    const s = store(state);
    s.add(answer('I agree. sk-ant-api03-REJECTED-STORE-SECRET-000000 {"atoms": [', { stopReason: 'max_tokens', reason: 'cut at the output limit: no JSON object' }));
    s.add(answer('two objects', { role: 'skeptic', reason: '2 JSON objects' }));
    const file = await s.save();
    assert.equal(file, path.join(rejectedAnswersDir(state, ROOT, 'linux'), 's-1f3a5c7e9b2d4f60.jsonl'));
    assert.ok(file);
    const kept = lines(file);
    assert.equal(kept.length, 2);
    assert.equal(kept[0]?.stop_reason, 'max_tokens');
    assert.equal(kept[0]?.reason, 'cut at the output limit: no JSON object');
    assert.match(String(kept[0]?.text), /^I agree\. \[redacted\] \{"atoms": \[$/);
    assert.equal(kept[1]?.role, 'skeptic');
    assert.ok(!readFileSync(file, 'utf8').includes('REJECTED-STORE-SECRET'));
    if (process.platform !== 'win32') {
      assert.equal(statSync(file).mode & 0o777, 0o600);
      assert.equal(statSync(path.dirname(file)).mode & 0o777, 0o700);
    }
  });

  it('keeps at most 64 KiB of an answer, cut between characters', async () => {
    const state = tempDir();
    const s = store(state);
    const long = 'é'.repeat(MAX_KEPT_ANSWER_BYTES);
    s.add(answer(long));
    const file = await s.save();
    assert.ok(file);
    const [line] = lines(file);
    const text = String(line?.text);
    assert.ok(Buffer.byteLength(text, 'utf8') <= MAX_KEPT_ANSWER_BYTES);
    assert.ok(/^é+$/.test(text), 'no character is split');
    assert.equal(line?.cut, true);
    assert.equal(line?.bytes, Buffer.byteLength(long, 'utf8'));
  });

  it('caps a scan file and counts the answers it leaves out', async () => {
    const state = tempDir();
    const s = store(state);
    for (let i = 0; i < 40; i++) s.add(answer('x'.repeat(60 * 1024)));
    const file = await s.save();
    assert.ok(file);
    const kept = lines(file);
    const last = kept.at(-1);
    assert.ok(typeof last?.omitted === 'number' && last.omitted > 0);
    assert.equal(kept.length - 1 + Number(last.omitted), 40);
    assert.ok(statSync(file).size <= MAX_REJECTED_FILE_BYTES + 100);
  });

  it('names a scan file by a plain scan id, or by a hash of any other', async () => {
    const state = tempDir();
    const odd = store(state, '../../outside');
    odd.add(answer('x'));
    const file = await odd.save();
    assert.ok(file);
    assert.match(path.basename(file), /^scan-[0-9a-f]{32}\.jsonl$/);
    assert.equal(path.dirname(file), rejectedAnswersDir(state, ROOT, 'linux'));
  });

  it('keeps the newest scans of a repository only', async () => {
    const state = tempDir();
    const dir = rejectedAnswersDir(state, ROOT, 'linux');
    mkdirSync(dir, { recursive: true });
    const base = Date.now() / 1000 - 10_000;
    for (let i = 0; i < MAX_KEPT_SCANS + 5; i++) {
      const file = path.join(dir, `s-earlier-${String(i).padStart(2, '0')}.jsonl`);
      writeFileSync(file, '{}\n');
      utimesSync(file, base + i, base + i);
    }
    writeFileSync(path.join(dir, 'notes.txt'), 'not a scan file');
    const s = store(state, 's-latest');
    s.add(answer('x'));
    await s.save();
    const left = readdirSync(dir).filter((n) => n.endsWith('.jsonl')).sort();
    assert.equal(left.length, MAX_KEPT_SCANS);
    assert.ok(left.includes('s-latest.jsonl'));
    assert.ok(!left.includes('s-earlier-00.jsonl') && !left.includes('s-earlier-05.jsonl'));
    assert.ok(left.includes('s-earlier-24.jsonl'));
    assert.ok(readdirSync(dir).includes('notes.txt'), 'other files are left alone');
  });
});
