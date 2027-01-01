/**
 * `hunterkai scan --byok` end to end, with the mock engine and a scripted provider (no network):
 * the follow-up turn, the skeptic pass and its switches, what reaches the engine, the receipt and
 * the summary of what the judge did.
 */

import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';

import type { FetchFn } from '../src/byok/provider.js';
import { daysAfterShippedPrices, readRecord, runCli, sampleRepo, tempDir, testHome, writeMockEngine } from './support/helpers.js';
import type { MockOptions } from './support/mock-engine.js';
import { scriptedAnthropic, type Script } from './support/scripted-provider.js';

const KEY = 'sk-ant-api03-BYOK-SCAN-TEST-KEY-hunterkai-0000000';
const NOW = daysAfterShippedPrices(8);

function setup(extraConfig: Record<string, unknown> = {}, engineOptions: MockOptions = {}) {
  const dir = tempDir();
  const record = path.join(dir, 'record.jsonl');
  const engine = writeMockEngine(dir, { recordFile: record, ...engineOptions });
  const home = testHome(engine, extraConfig);
  return { env: { ...home.env, HUNTERKAI_ANTHROPIC_API_KEY: KEY }, record };
}

function submissions(record: string): Array<Record<string, unknown>> {
  return readRecord(record)
    .filter((e) => e.type === 'request' && e.method === 'submit_claims')
    .map((e) => e.params ?? {});
}

/** HK-0002: the hunter leaves atoms out, then completes them; the skeptic has no objection.
 * HK-0003: the hunter agrees, and the skeptic objects at the sink, which the engine cannot certify. */
const SCRIPT: Script = (turn, candidate) => {
  if (turn === 'skeptic') return candidate === 'HK-0003' ? 'object' : 'no-objection';
  if (turn === 'follow-up') return 'complete';
  return candidate === 'HK-0002' ? 'partial' : 'complete';
};

describe('hunterkai scan --byok', () => {
  it('asks again once, records the skeptic\'s dispute, and says what each candidate ended as', async () => {
    const { env, record } = setup();
    const { fetch, calls } = scriptedAnthropic(SCRIPT);
    const result = await runCli(['scan', sampleRepo(), '--byok', '--skeptic', '--budget', '1'], { env, deps: { fetch }, now: NOW });
    assert.equal(result.code, 0, result.stderr);

    // The skeptic's call goes out alongside the hunter's; the follow-up turn comes after the hunter's.
    const turns = (id: string): string[] => calls.filter((c) => c.candidate === id).map((c) => c.turn);
    assert.deepEqual([...turns('HK-0002')].sort(), ['follow-up', 'hunter', 'skeptic']);
    assert.ok(turns('HK-0002').indexOf('hunter') < turns('HK-0002').indexOf('follow-up'));
    assert.deepEqual([...turns('HK-0003')].sort(), ['hunter', 'skeptic']);
    const followUp = calls.find((c) => c.turn === 'follow-up');
    assert.ok(followUp);
    const sent = JSON.parse(followUp.body) as { messages: Array<{ role: string; content: string }> };
    assert.deepEqual(
      sent.messages.map((m) => m.role),
      ['user', 'assistant', 'user'],
    );
    assert.match(sent.messages[2]?.content ?? '', /does not hold source_controlled, reaches_position/);

    // What reached the engine: one hunter and one skeptic submission per candidate.
    const subs = submissions(record);
    const judges = subs.map((s) => [s.id, (s.judge as { role: string; prompt: string }).role, (s.judge as { prompt: string }).prompt]);
    assert.deepEqual(
      judges.sort(),
      [
        ['HK-0002', 'hunter', 'hunter-v5'],
        ['HK-0002', 'skeptic', 'skeptic-v4'],
        ['HK-0003', 'hunter', 'hunter-v5'],
        ['HK-0003', 'skeptic', 'skeptic-v4'],
      ],
    );
    const hunter = subs.find((s) => s.id === 'HK-0002' && (s.judge as { role: string }).role === 'hunter');
    assert.equal((hunter?.atoms as unknown[]).length, 4, 'the completed answer is submitted');
    const usage = hunter?.usage as { input_tokens: number } | undefined;
    assert.equal(usage?.input_tokens, 1000, 'the usage of both hunter calls');

    // The receipt counts both roles and the follow-up turn.
    assert.match(result.stderr, /calls {9}5 sent, 0 failed, 0 retries/);
    assert.match(result.stderr, /by role {7}hunter 3 \(1 follow-up turn\), skeptic 2/);
    assert.match(result.stderr, /skeptic {7}0 objections certified, 1 disputed, 0 refused, 1 no objection, not judged 0/);
    // The summary: every candidate once. A dispute never hides a finding.
    assert.match(result.stderr, /BYOK judge: 2 candidate\(s\)/);
    assert.match(result.stderr, /raised to Validated {2}2/);
    assert.match(result.stderr, /still candidates {5}0 judged, not raised/);
    assert.match(result.stderr, /objected to {10}0 Unresolved by an objection the engine certified/);
    assert.match(result.stderr, /not judged {11}0, listed as candidates/);
    assert.match(result.stderr, /skeptic {14}1 dispute\(s\) the engine could not certify: still listed/);
    assert.ok(!/precision|recall|%/.test(result.stderr));
    assert.ok(!result.stderr.includes(KEY));
  });

  it('counts every candidate the same way in the receipt, the summary and the per-candidate lines', async () => {
    // Every chop holds a check: complete claims are not raised. The engine certifies a guard
    // objection at a guard node, and the skeptic of HK-0003 makes one.
    const { env } = setup({}, { sliceGuards: 1, certifyObjections: true });
    const script: Script = (turn, candidate) => {
      if (turn === 'skeptic') return candidate === 'HK-0003' ? 'object-guard' : 'no-objection';
      return candidate === 'HK-0002' ? 'decline' : 'complete';
    };
    const { fetch } = scriptedAnthropic(script);
    const result = await runCli(['scan', sampleRepo(), '--byok', '--skeptic', '--budget', '1'], { env, deps: { fetch }, now: NOW });
    assert.equal(result.code, 0, result.stderr);
    const counted = (pattern: RegExp): number => Number(pattern.exec(result.stderr)?.[1] ?? Number.NaN);

    // The receipt.
    assert.match(result.stderr, /candidates {4}2: judged 2, not judged 0/);
    assert.match(result.stderr, /skeptic {7}1 objection certified, 0 disputed, 0 refused, 1 no objection, not judged 0/);
    // The summary.
    const raised = counted(/raised to Validated {2}(\d+)/);
    const still = counted(/still candidates {5}(\d+) judged, not raised/);
    const objected = counted(/objected to {10}(\d+) Unresolved/);
    const notJudged = counted(/not judged {11}(\d+)/);
    assert.deepEqual([raised, still, objected, notJudged], [0, 1, 1, 0]);
    assert.match(result.stderr, /still candidates {5}1 judged, not raised, listed as candidates \(declined 1\)/);
    // One line per candidate not raised: as many as the summary counts.
    const lines = result.stderr.split('\n').filter((l) => /^BYOK: HK-\d{4} /.test(l));
    assert.deepEqual(lines, [
      'BYOK: HK-0002 judged, not raised (the model declined)',
      "BYOK: HK-0003 not listed by default: the engine certified the skeptic's guard objection",
    ]);
    assert.equal(lines.length, still + objected + notJudged);
  });

  it('keeps a complete claim a candidate when the chop holds checks, and says why', async () => {
    const { env } = setup({}, { sliceGuards: 1 });
    const { fetch } = scriptedAnthropic();
    const result = await runCli(['scan', sampleRepo(), '--byok', '--budget', '1'], { env, deps: { fetch }, now: NOW });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stderr, /raised to Validated {2}0/);
    assert.match(result.stderr, /still candidates {5}2 judged, not raised, listed as candidates \(checks on the chop 2\)/);
    assert.match(
      result.stderr,
      /BYOK: HK-0002 judged, not raised \(the chop holds checks the engine cannot rule out as guards \(first at app\/views\.py:14\)\)/,
    );
  });

  it('keeps a candidate the judge could not confirm, with the atoms it left out', async () => {
    const { env } = setup();
    const { fetch } = scriptedAnthropic((turn) => (turn === 'skeptic' ? 'no-objection' : 'partial'));
    const result = await runCli(['scan', sampleRepo(), '--byok', '--budget', '1'], { env, deps: { fetch }, now: NOW });
    assert.equal(result.code, 0, result.stderr);
    assert.match(
      result.stderr,
      /still candidates {5}2 judged, not raised, listed as candidates \(atoms left out: source_controlled 2, reaches_position 2\)/,
    );
    assert.match(result.stderr, /raised to Validated {2}0/);
  });

  it('records an objection off the evidence path as refused', async () => {
    const { env, record } = setup();
    const { fetch } = scriptedAnthropic((turn) => (turn === 'skeptic' ? 'object-off-chop' : 'complete'));
    const result = await runCli(['scan', sampleRepo(), '--byok', '--skeptic', '--budget', '1'], { env, deps: { fetch }, now: NOW });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stderr, /skeptic {14}2 objection\(s\) refused: they cited no node of the evidence path/);
    assert.match(result.stderr, /raised to Validated {2}2/);
    assert.equal(submissions(record).filter((s) => (s.judge as { role: string }).role === 'skeptic').length, 2);
  });

  it('still reports when a skeptic cites a scan id the engine refuses', async () => {
    const { env, record } = setup();
    const { fetch, calls } = scriptedAnthropic((turn, candidate) =>
      turn === 'skeptic' ? (candidate === 'HK-0002' ? 'object-bad-scan-id' : 'no-objection') : 'complete',
    );
    const result = await runCli(['scan', sampleRepo(), '--byok', '--skeptic', '--budget', '1'], { env, deps: { fetch }, now: NOW });
    assert.equal(result.code, 0, result.stderr);
    assert.equal(calls.length, 4, 'both candidates are judged by both roles');
    assert.match(result.stderr, /HK-0002: invalid skeptic answer \(the objection cites another scan\)/);
    assert.match(result.stderr, /raised to Validated {2}2/);
    assert.match(result.stderr, /skeptic not judged {3}invalid_output 1/);
    assert.ok(result.stdout.length > 0, 'the report is printed');
    const skeptics = submissions(record).filter((s) => (s.judge as { role: string }).role === 'skeptic');
    assert.deepEqual(
      skeptics.map((s) => [s.id, 'not_judged' in s ? s.not_judged : 'atoms']).sort(),
      [
        ['HK-0002', 'invalid_output'],
        ['HK-0003', 'atoms'],
      ],
    );
  });

  it('runs no skeptic by default, with --no-skeptic, or when byok.skeptic is false', async () => {
    for (const [argv, config] of [
      [[], {}],
      [['--no-skeptic'], {}],
      [[], { byok: { skeptic: false } }],
      [['--no-skeptic'], { byok: { skeptic: true } }],
    ] as const) {
      const { env, record } = setup(config);
      const { fetch, calls } = scriptedAnthropic();
      const result = await runCli(['scan', sampleRepo(), '--byok', '--budget', '1', ...argv], { env, deps: { fetch }, now: NOW });
      assert.equal(result.code, 0, result.stderr);
      assert.deepEqual(
        calls.map((c) => c.turn),
        ['hunter', 'hunter'],
      );
      assert.ok(submissions(record).every((s) => (s.judge as { role: string }).role === 'hunter'));
      assert.match(result.stderr, /without the skeptic pass/);
      assert.ok(!/objected to|skeptic {7}/.test(result.stderr), result.stderr);
    }
  });

  it('runs the skeptic with --skeptic, or when byok.skeptic is true', async () => {
    for (const [argv, config] of [
      [['--skeptic'], {}],
      [[], { byok: { skeptic: true } }],
      [['--skeptic'], { byok: { skeptic: false } }],
    ] as const) {
      const { env, record } = setup(config);
      const { fetch, calls } = scriptedAnthropic();
      const result = await runCli(['scan', sampleRepo(), '--byok', '--budget', '1', ...argv], { env, deps: { fetch }, now: NOW });
      assert.equal(result.code, 0, result.stderr);
      assert.deepEqual(
        calls.map((c) => c.turn).sort(),
        ['hunter', 'hunter', 'skeptic', 'skeptic'],
      );
      assert.equal(submissions(record).filter((s) => (s.judge as { role: string }).role === 'skeptic').length, 2);
      assert.match(result.stderr, /with the skeptic pass/);
    }
  });

  it('sends a call once and books it once when fetch gives up waiting for the answer', async () => {
    const { env, record } = setup();
    let calls = 0;
    const tooSlow: FetchFn = async () => {
      calls += 1;
      throw new TypeError('fetch failed', { cause: Object.assign(new Error('the cause'), { code: 'UND_ERR_HEADERS_TIMEOUT' }) });
    };
    const result = await runCli(['scan', sampleRepo(), '--byok'], { env, deps: { fetch: tooSlow }, now: NOW });
    assert.equal(calls, 2, 'one call for each candidate');
    assert.deepEqual(submissions(record).map((s) => s.not_judged), ['timeout', 'timeout']);
    assert.match(result.stderr, /^BYOK: HK-0002: the call timed out \(hunter\)$/m);
    assert.match(result.stderr, /calls {9}2 sent, 2 failed, 0 retries/);
    assert.doesNotMatch(result.stderr, /could not be reached|retrying/);
  });

  it('accepts and shows the byok.skeptic setting', async () => {
    const { env } = setup();
    assert.equal((await runCli(['config', 'set', 'byok.skeptic', 'false'], { env })).code, 0);
    assert.equal((await runCli(['config', 'get', 'byok.skeptic'], { env })).stdout, 'byok.skeptic = false\n');
    assert.equal((await runCli(['config', 'set', 'byok.skeptic', 'maybe'], { env })).code, 2);
  });
});

describe('hunterkai scan --byok --fail-on validated', () => {
  const refuseKey: FetchFn = async () => new Response('{"error":{"type":"authentication_error"}}', { status: 401 });
  const incomplete = scriptedAnthropic(() => 'partial').fetch;
  /** Answers the first turn about each candidate, then no more. */
  const refuseFollowUp: FetchFn = (input, init) => {
    const { messages } = JSON.parse(String(init?.body)) as { messages: unknown[] };
    return messages.length > 1 ? refuseKey(input, init) : incomplete(input, init);
  };
  /** Ctrl-C while the first call waits, as the command sees it: a real signal would end the test run too. */
  const interrupt: FetchFn = async (_input, init) => {
    if (init?.signal?.aborted !== true) for (const listener of process.listeners('SIGINT').slice(-1)) listener('SIGINT');
    throw new Error('the connection was closed');
  };

  async function gate(tiers: string | undefined, fetch: FetchFn, options: { args?: string[]; engine?: MockOptions } = {}) {
    const { env } = setup({}, options.engine);
    const args = ['--byok', ...(tiers === undefined ? [] : ['--fail-on', tiers]), ...(options.args ?? [])];
    const result = await runCli(['scan', sampleRepo(), ...args], { env, deps: { fetch }, now: NOW });
    assert.match(result.stdout, /^HunterKai mock report\n/, 'the report is printed');
    return { code: result.code, said: result.stderr.split('\n').filter((line) => line.startsWith('hunterkai: --fail-on')) };
  }
  const undecided = (n: number, reason: string) => ({
    code: 3,
    said: [`hunterkai: --fail-on: ${n} candidate(s) got no full answer from the model (${reason} ${n}), so a validated finding may be missing`],
  });
  const noneJudged = (n: number) => ({
    code: 3,
    said: [`hunterkai: --fail-on: none of ${n} candidate(s) could be judged, because calls to the provider failed, so this scan does not pass`],
  });

  it('never passes when the model did not answer', async () => {
    assert.deepEqual(await gate('validated', refuseKey), undecided(2, 'provider_error'));
    assert.deepEqual(await gate('validated-policy,validated', refuseFollowUp), undecided(2, 'provider_error'));
    assert.deepEqual(await gate('validated', interrupt), undecided(2, 'cancelled'));
  });

  it('passes when no candidate that counts for it lacks an answer', async () => {
    const passed = { code: 0, said: [] };
    assert.deepEqual(await gate('validated', scriptedAnthropic(() => 'decline').fetch), passed);
    assert.deepEqual(await gate('validated', scriptedAnthropic(() => 'unusable').fetch), passed, 'an answer the judge cannot use');
    assert.deepEqual(await gate('validated', refuseKey, { args: ['--budget', '0.0001'] }), passed, 'the limit the user set');
    const oneAnswer = scriptedAnthropic(() => 'decline').fetch;
    let calls = 0;
    const refuseLater: FetchFn = (input, init) => ((calls += 1) === 1 ? oneAnswer(input, init) : refuseKey(input, init));
    assert.deepEqual(await gate('suppressed', refuseLater), passed, 'the judge gives no finding this tier');
    assert.deepEqual(await gate('suppressed', refuseKey), noneJudged(2), 'the judge never ran');
    assert.deepEqual(await gate(undefined, refuseKey), passed, 'no gate');
    assert.equal((await gate('candidate', refuseKey)).code, 1, 'a candidate that is not judged stays one');
  });

  it('asks about new candidates only in a diff scan', async () => {
    const selected = ['hk1-000000000000000000000002'];
    const args = ['--diff', 'main'];
    assert.deepEqual(await gate('validated', refuseKey, { args, engine: { diff: { selected } } }), undecided(1, 'provider_error'));
    const known = await gate('validated', refuseKey, { args, engine: { diff: { selected, inBase: selected } } });
    assert.deepEqual(known, noneJudged(1), 'no new candidate lacks an answer, but the judge never ran');
  });
});
