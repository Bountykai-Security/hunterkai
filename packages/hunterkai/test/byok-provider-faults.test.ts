/**
 * `hunterkai scan --byok` against a stand-in provider on 127.0.0.1 that refuses the key, has no
 * credit, stays busy or answers in an odd way: how many calls are sent, what the user is told, and
 * the exit status.
 */

import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';

import type { Finding } from '../src/types.js';
import { SHIPPED_PRICE_DATE, daysAfterShippedPrices, readRecord, runCli, sampleRepo, tempDir, testHome, writeMockEngine } from './support/helpers.js';
import { defaultFindings, type MockOptions } from './support/mock-engine.js';
import { callsUntilThreeGaveUp, completeAtoms } from './support/fake-provider.js';
import {
  KEY_REFUSED,
  agreed,
  answered,
  declined,
  failed,
  standInProvider,
  unreachableProvider,
  type StandInCall,
  type StandInScript,
} from './support/stand-in-provider.js';

const KEY = 'sk-ant-api03-STAND-IN-TEST-KEY-hunterkai-000000';
const NOW = daysAfterShippedPrices(8);

/** `n` open candidates, HK-0101 and up: copies of the mock's SQL injection finding. */
function candidates(n: number, change: (id: string) => Partial<Finding> = () => ({})): Finding[] {
  const base = defaultFindings().find((f) => f.tier === 'candidate');
  assert.ok(base);
  return Array.from({ length: n }, (_v, i) => {
    const number = 101 + i;
    const id = `HK-${String(number).padStart(4, '0')}`;
    return { ...base, id, occurrence_id: `hk1-${String(number).padStart(24, '0')}`, ...change(id) };
  });
}

interface Judged {
  /** Command-line arguments after `scan <repo> --byok`. */
  args?: string[];
  byok?: Record<string, unknown>;
  engine?: MockOptions;
  /** Keep the key in the configuration file instead of the environment. */
  keyInConfig?: boolean;
}

/** One `scan --byok` against a stand-in that follows `script`, with one call in flight at a time. */
async function judge(script: StandInScript, run: Judged = {}) {
  const { baseUrl, calls } = await standInProvider(script);
  const dir = tempDir();
  const record = path.join(dir, 'record.jsonl');
  const engine = writeMockEngine(dir, { recordFile: record, findings: candidates(6), ...run.engine });
  const home = testHome(engine, {
    byok: { base_url: baseUrl, concurrency: 1, ...run.byok },
    ...(run.keyInConfig ? { keys: { anthropic: KEY } } : {}),
  });
  const env = run.keyInConfig ? home.env : { ...home.env, HUNTERKAI_ANTHROPIC_API_KEY: KEY };
  const result = await runCli(['scan', sampleRepo(), '--byok', ...(run.args ?? [])], { env, now: NOW });
  assert.ok(!result.stderr.includes(KEY) && !result.stdout.includes(KEY), 'the key is never printed');
  const submitted = readRecord(record)
    .filter((e) => e.type === 'request' && e.method === 'submit_claims')
    .map((e) => e.params ?? {});
  const said = (pattern: RegExp): string[] => result.stderr.split('\n').filter((line) => pattern.test(line));
  return { ...result, calls, submitted, said };
}

const NO_CREDIT = failed(400, 'invalid_request_error', 'Your credit balance is too low to access the API.');

describe('a provider that refuses the calls of a scan', () => {
  it('ends the run at the first refused key, and says where the key came from', async () => {
    const run = await judge(() => KEY_REFUSED, { args: ['--budget', '5'] });
    assert.equal(run.calls.length, 1, 'one call, not one for each candidate');
    assert.deepEqual(run.said(/invalid x-api-key/), [
      'BYOK: the provider refused the key, so no more calls are sent: Anthropic API returned HTTP 401: invalid x-api-key. ' +
        'The key came from the environment variable HUNTERKAI_ANTHROPIC_API_KEY; to use another, change that variable, ' +
        'or remove it and run: hunterkai config set keys.anthropic -',
    ]);
    // Every candidate still ends in one state, recorded with the engine.
    assert.match(run.stderr, /not judged {11}6 \(provider_error 6\), listed as candidates/);
    assert.deepEqual(run.submitted.map((s) => s.not_judged), Array.from({ length: 6 }, () => 'provider_error'));
    assert.match(run.stderr, /calls {9}1 sent, 1 failed, 0 retries/);
    assert.equal(run.code, 0, 'without --fail-on the report is the result');
    assert.match(run.stdout, /^HunterKai mock report\n/);
  });

  it('names the configuration file when the key came from there', async () => {
    const run = await judge(() => KEY_REFUSED, { keyInConfig: true });
    assert.equal(run.calls[0]?.key, KEY);
    assert.equal(run.said(/The key came from keys\.anthropic in your HunterKai configuration; to use another, run: hunterkai config set keys\.anthropic -$/).length, 1);
  });

  it('ends the run when a second candidate gets the same error', async () => {
    const run = await judge(() => NO_CREDIT);
    assert.equal(run.calls.length, 2);
    const stop = run.said(/so no more calls are sent/);
    assert.equal(stop.length, 1, run.stderr);
    assert.match(
      stop[0] ?? '',
      /^BYOK: the provider rejected the calls about two candidates with the same error, so no more calls are sent: Anthropic API returned HTTP 400: Your credit balance is too low to access the API\. The model is claude-opus-5-6; to use another, run: hunterkai config set byok\.model <model id>\. The key came from the environment variable HUNTERKAI_ANTHROPIC_API_KEY;/,
    );
    assert.match(run.stderr, /not judged {11}6 \(provider_error 6\)/);
  });

  it('names the model, and how to choose another, when the provider rejects it', async () => {
    const run = await judge((call) => failed(404, 'not_found_error', `model: ${call.model}`), { byok: { model: 'claude-opus-5-5' }, keyInConfig: true });
    assert.equal(run.calls.length, 2);
    assert.deepEqual(run.said(/so no more calls are sent/), [
      'BYOK: the provider rejected the calls about two candidates with the same error, so no more calls are sent: ' +
        'Anthropic API returned HTTP 404: model: claude-opus-5-5. ' +
        'The model is claude-opus-5-5; to use another, run: hunterkai config set byok.model <model id>. ' +
        'The key came from keys.anthropic in your HunterKai configuration; to use another, run: hunterkai config set keys.anthropic -',
    ]);
  });

  it('goes on when the error belongs to single candidates', async () => {
    // The same error for two candidates, but the provider answers about the ones between them.
    const some: StandInScript = (call) =>
      call.candidate === 'HK-0102' || call.candidate === 'HK-0104' ? failed(400, 'invalid_request_error', 'the prompt was rejected') : agreed(call);
    const run = await judge(some);
    assert.equal(run.calls.length, 6);
    assert.match(run.stderr, /raised to Validated {2}4/);
    assert.deepEqual(run.said(/so no more calls are sent/), []);

    // Different errors in a row are no sign that the next call fails too.
    const each = await judge((call) => failed(400, 'invalid_request_error', `the prompt of ${call.candidate} is too long`));
    assert.equal(each.calls.length, 6);
  });

  it('counts the calls of both roles about one candidate as one', async () => {
    const script: StandInScript = (call) => (call.candidate === 'HK-0101' ? NO_CREDIT : declined());
    const run = await judge(script, { args: ['--skeptic'], engine: { findings: candidates(2) } });
    assert.deepEqual(run.calls.map((c) => c.candidate).sort(), ['HK-0101', 'HK-0101', 'HK-0102', 'HK-0102']);
    assert.deepEqual(run.said(/so no more calls are sent/), []);
  });

  it('stops the calls that wait, and uses the answers that are on their way', async () => {
    // Four in flight: one refused key ends the run; the answers of the other three still count.
    const script: StandInScript = (call) => (call.candidate === 'HK-0102' ? KEY_REFUSED : agreed(call));
    const run = await judge(script, { byok: { concurrency: 4 }, engine: { findings: candidates(40) } });
    assert.ok(run.calls.length < 40, `${run.calls.length} calls`);
    const raised = Number(/raised to Validated {2}(\d+)/.exec(run.stderr)?.[1]);
    assert.equal(raised, run.calls.length - 1, 'every answered call is used');
    assert.equal(run.said(/so no more calls are sent/).length, 1);
  });
});

describe('a provider that stays rate limited', () => {
  const busy = (retryAfter: string, status = 429): StandInScript => () =>
    failed(status, status === 429 ? 'rate_limit_error' : 'overloaded_error', 'You have reached the limit of your workspace.', { 'retry-after': retryAfter });

  it('ends the run at once when it asks to wait more than a minute, and shows its message', async () => {
    for (const [retryAfter, wait] of [['61', '2 minutes'], ['3600', '60 minutes'], ['86400', '24 hours'], ['1000000', '12 days']] as const) {
      const run = await judge(busy(retryAfter), { engine: { findings: candidates(13) } });
      assert.equal(run.calls.length, 1, 'one call, not four for each candidate');
      assert.deepEqual(run.said(/reached the limit/), [
        `BYOK: the provider asks to wait ${wait} before the next call, so no more calls are sent: ` +
          'Anthropic API returned HTTP 429: You have reached the limit of your workspace. Scan again later.',
      ]);
      assert.match(run.stderr, /not judged {11}13 \(provider_error 13\)/);
    }
  });

  it('ends the run when three candidates in a row end rate limited or overloaded', async () => {
    for (const status of [429, 529]) {
      const run = await judge(busy('0', status), { engine: { findings: candidates(13) } });
      assert.equal(run.calls.length, 12, 'the four calls of three candidates');
      assert.deepEqual(run.said(/so no more calls are sent/), [
        'BYOK: the calls about 3 candidates in a row ended rate limited or overloaded, so no more calls are sent: ' +
          `Anthropic API returned HTTP ${status}: You have reached the limit of your workspace. Scan again later.`,
      ]);
      const parallel = await judge(busy('0', status), { byok: { concurrency: 4 }, engine: { findings: candidates(13) } });
      const about = parallel.calls.map((c) => c.candidate);
      assert.equal(about.length, callsUntilThreeGaveUp(about), about.join(' '));
      assert.equal(parallel.said(/so no more calls are sent/).length, 1);
      assert.match(parallel.stderr, /spent {9}\$0\.0000$/m, 'a call that the provider had no room for costs nothing');
    }
  });

  it('goes on while calls are answered in between', async () => {
    const answeredOnes = ['HK-0103', 'HK-0106'];
    const script: StandInScript = (call, index) => (answeredOnes.includes(call.candidate) ? agreed(call) : busy('0')(call, index));
    const run = await judge(script);
    assert.equal(run.calls.length, 4 * 4 + 2);
    assert.match(run.stderr, /raised to Validated {2}2/);
    assert.deepEqual(run.said(/so no more calls are sent/), []);
  });
});

describe('the line before the first call', () => {
  it('names the budget as the limit, and no other amount', async () => {
    for (const [args, pass] of [[[], 'without'], [['--skeptic'], 'with']] as Array<[string[], string]>) {
      const run = await judge(() => declined(), { args: ['--budget', '2.5', ...args] });
      assert.deepEqual(run.said(/eligible for judging/), [
        `BYOK: 6 candidate(s) eligible for judging with anthropic/${run.calls[0]?.model}, ${pass} the skeptic pass; ` +
          `this scan cannot spend more than --budget ($2.5000, prices dated ${SHIPPED_PRICE_DATE})`,
      ]);
      const spent = Number(/spent {9}\$(\d+\.\d+)/.exec(run.stderr)?.[1]);
      assert.ok(spent > 0 && spent < 2.5, `$${spent}`);
    }
  });
});

describe('a budget too small for one call', () => {
  const hint =
    /^BYOK: no candidate was judged: a call is sent only when its worst case fits in what is left of --budget \(here \$0\.0500\), and the smallest one needs \$(\d+\.\d\d)\. Give --budget \1 or more, or lower byok\.max_output_tokens \(now 16000\): hunterkai config set byok\.max_output_tokens <number>$/;

  it('names the smallest budget that sends a call, and the other way to make room', async () => {
    for (const skeptic of [[], ['--skeptic']]) {
      const run = await judge(() => declined(), { args: ['--budget', '0.05', ...skeptic] });
      assert.equal(run.calls.length, 0);
      assert.match(run.stderr, /not judged {11}6 \(budget 6\)/);
      const [line, ...others] = run.said(/worst case/);
      assert.deepEqual(others, []);
      const smallest = hint.exec(line ?? '')?.[1];
      assert.ok(smallest, line);
      // The advice holds: that budget judges a candidate, and one cent less judges none.
      const enough = await judge(() => declined(), { args: ['--budget', smallest, ...skeptic] });
      assert.match(enough.stderr, /judged, not raised, listed as candidates \(declined [1-6]\)/);
      assert.deepEqual(enough.said(/worst case/), []);
      const less = await judge(() => declined(), { args: ['--budget', (Number(smallest) - 0.01).toFixed(2), ...skeptic] });
      assert.equal(less.calls.filter((c) => c.turn === 'hunter').length, 0);
      assert.equal(less.said(/worst case/).length, 1);
    }
    const lower = await judge(() => declined(), { args: ['--budget', '0.05'], byok: { max_output_tokens: 300 } });
    assert.ok(lower.calls.length > 0, 'fewer output tokens reserve less');
  });

  it('says nothing of the kind once a call was sent', async () => {
    // Room for some candidates, not for all.
    const run = await judge(() => declined(), { args: ['--budget', '0.42'], engine: { findings: candidates(40) } });
    assert.ok(run.calls.length > 0 && run.calls.length < 40, `${run.calls.length} calls`);
    assert.match(run.stderr, /not judged .*\(budget \d+\)/);
    assert.deepEqual(run.said(/worst case/), []);
  });
});

describe('answers without usable token counts', () => {
  it('keep the whole reservation of their call, so the budget still ends the run', async () => {
    for (const [input_tokens, output_tokens] of [[null, null], [0, 0], ['500', '50'], [500, 0]]) {
      const usage = { input_tokens, output_tokens };
      const run = await judge(() => declined({ usage }), { args: ['--budget', '1'], engine: { findings: candidates(12) } });
      assert.equal(run.calls.length, 2, 'each may have cost about $0.37');
      assert.match(run.stderr, /2 judged, not raised, listed as candidates \(declined 2\)/, 'the answers are used');
      assert.match(run.stderr, /not judged {11}10 \(budget 10\)/);
      const [, spent, bound] = /spent {9}\$(\d+\.\d+) \(includes an upper bound of \$(\d+\.\d+) for calls that returned no usage\)/.exec(run.stderr) ?? [];
      assert.ok(Number(spent) > 0.7 && Number(spent) < 1, run.stderr);
      assert.equal(bound, spent, 'all of it is an upper bound');
    }
  });
});

describe('candidates that the engine cannot raise', () => {
  const guarded = candidates(6, (id) => (Number(id.slice(3)) % 2 === 1 ? { guards_on_chop: ['comparison in app.views.search'] } : {}));
  const judgedLast =
    'BYOK: judged last: 3 candidate(s) whose path holds a check that may be a guard; the engine raises none of these, whatever the model answers';

  it('are judged after the others, and one line says so', async () => {
    const run = await judge(() => declined(), { engine: { findings: guarded } });
    assert.deepEqual(run.calls.map((c) => c.candidate), ['HK-0102', 'HK-0104', 'HK-0106', 'HK-0101', 'HK-0103', 'HK-0105']);
    assert.deepEqual(run.said(/judged last/), [judgedLast]);
    assert.match(run.stderr, /6 judged, not raised, listed as candidates \(declined 6\)/);
    const open = await judge(() => declined());
    assert.deepEqual(open.calls.map((c) => c.candidate), ['HK-0101', 'HK-0102', 'HK-0103', 'HK-0104', 'HK-0105', 'HK-0106']);
    assert.deepEqual(open.said(/judged last/), []);
  });

  it('are the ones left out when the budget ends early', async () => {
    // Each call may cost about $0.37 and costs $0.12: the third leaves too little for a fourth.
    const dear: StandInScript = () => declined({ usage: { input_tokens: 10_000, output_tokens: 4000 } });
    const run = await judge(dear, { args: ['--budget', '0.7'], engine: { findings: guarded } });
    assert.deepEqual(run.calls.map((c) => c.candidate), ['HK-0102', 'HK-0104', 'HK-0106']);
    assert.match(run.stderr, /not judged {11}3 \(budget 3\)/);
  });
});

describe('answers that are not quite in shape', () => {
  const decline = '{"atom":"decline","reason":"not-a-vulnerability"}';

  it('uses an answer without its malformed notes, and says so', async () => {
    const run = await judge(
      (call) => answered(JSON.stringify({ atoms: [...completeAtoms(call.firstUser), { atom: 'judgement_note', code: 'n'.repeat(80) }, { atom: 'path_feasible' }] })),
      { engine: { findings: candidates(1) } },
    );
    assert.equal(run.calls.length, 1);
    assert.match(run.stderr, /raised to Validated {2}1/);
    assert.deepEqual(run.said(/malformed/), [
      'BYOK: HK-0101: left 2 malformed note(s) out of the answer; they decide nothing, and its other atoms are used',
    ]);
    assert.deepEqual((run.submitted[0]?.atoms as Array<{ atom: string }>).map((a) => a.atom), ['flows', 'source_controlled', 'reaches_position', 'no_class_sanitizer']);
  });

  it('takes a decline without its list, and never a list that was cut', async () => {
    const whole = await judge(() => answered(decline), { engine: { findings: candidates(1) } });
    assert.match(whole.stderr, /1 judged, not raised, listed as candidates \(declined 1\)/);
    assert.deepEqual(whole.submitted[0]?.atoms, [JSON.parse(decline)]);
    for (const [text, stop] of [
      [`{"atoms":[${decline}`, 'max_tokens'],
      [`{"atoms":[${decline}`, 'end_turn'],
      [decline, 'max_tokens'],
      [decline, 'model_context_window_exceeded'],
    ] as const) {
      const run = await judge(() => answered(text, { stop_reason: stop }), { engine: { findings: candidates(1) } });
      assert.equal(run.submitted[0]?.not_judged, 'invalid_output', `${text} (${stop})`);
      assert.equal(run.calls.length, 1, 'an answer that cannot be used is not asked for again');
    }
  });
});

describe('answers that end in another way than usual', () => {
  /** What one candidate ends as, and the one line about its answer, when the model always replies like this. */
  async function ends(script: StandInScript, args: string[] = []) {
    const run = await judge(script, { args, engine: { findings: candidates(1) } });
    return { run, atoms: run.submitted[0]?.atoms, notJudged: run.submitted[0]?.not_judged, lines: run.said(/^BYOK: HK-0101: /) };
  }

  it('names the documented category of a refusal, and repeats no other text', async () => {
    const refusal = (details: unknown): StandInScript => () => answered('', { content: [], stop_reason: 'refusal', stop_details: details });
    for (const category of ['cyber', 'bio', 'frontier_llm', 'reasoning_extraction', 'general_harms']) {
      const { notJudged, lines } = await ends(refusal({ type: 'refusal', category, explanation: 'EXPLAINED' }));
      assert.equal(notJudged, 'refused');
      assert.deepEqual(lines, [`BYOK: HK-0101: the model refused (category ${category})`]);
    }
    for (const details of [{ type: 'refusal', category: 'ANOTHER-WORD', explanation: 'EXPLAINED' }, { category: null }, { category: ['cyber'] }, null, 'cyber', undefined]) {
      const { run, notJudged, lines } = await ends(refusal(details));
      assert.equal(notJudged, 'refused');
      assert.deepEqual(lines, ['BYOK: HK-0101: the model refused'], JSON.stringify(details));
      assert.ok(!/ANOTHER-WORD|EXPLAINED/.test(run.stderr + run.stdout));
    }
    const skeptic = await ends(refusal({ category: 'cyber' }), ['--skeptic']);
    assert.deepEqual(skeptic.lines.sort(), ['BYOK: HK-0101: the model refused (category cyber)', 'BYOK: HK-0101: the model refused (category cyber) (skeptic)']);
  });

  it('says so when a follow-up is refused, and submits the first answer', async () => {
    const script: StandInScript = (call) =>
      call.turn === 'hunter'
        ? answered(JSON.stringify({ atoms: completeAtoms(call.firstUser).slice(0, 2) }))
        : answered('', { stop_reason: 'refusal', stop_details: { category: 'cyber' } });
    const { atoms, lines } = await ends(script);
    assert.equal((atoms as unknown[]).length, 2);
    assert.ok(lines.includes('BYOK: HK-0101: the model refused (category cyber)'), lines.join('\n'));
  });

  it('discards an answer that the provider reports as off its schema, although it can be read', async () => {
    const complete = (call: StandInCall): string => JSON.stringify({ atoms: completeAtoms(call.firstUser) });
    const { run, notJudged, lines } = await ends((call) => answered(complete(call), { stop_reason: 'schema_enforcement_failed' }));
    assert.equal(notJudged, 'invalid_output');
    assert.match(run.stderr, /raised to Validated {2}0/);
    assert.deepEqual(lines, ['BYOK: HK-0101: invalid answer (the provider reports that the answer does not keep to its schema (schema_enforcement_failed))']);
    const objected = await ends(
      (call) => (call.turn === 'skeptic' ? answered('{"atoms":[{"atom":"judgement_note","code":"no-objection"}]}', { stop_reason: 'schema_enforcement_failed' }) : agreed(call)),
      ['--skeptic'],
    );
    assert.match(objected.run.stderr, /skeptic not judged {3}invalid_output 1/);
  });

  it('says that an answer was cut, and why, or that it is empty', async () => {
    const draft = '{"atoms":[{"atom":"flows",';
    for (const [text, stop, why] of [
      [draft, 'max_tokens', 'cut at the output limit; byok.max_output_tokens is 16000'],
      ['', 'max_tokens', 'cut at the output limit; byok.max_output_tokens is 16000'],
      [draft, 'model_context_window_exceeded', 'cut because the context window of the model is full'],
      ['', 'model_context_window_exceeded', 'cut because the context window of the model is full'],
      ['', 'end_turn', 'the answer is empty'],
      [' \n', 'stop', 'the answer is empty'],
      ['The flow looks real.', 'end_turn', 'no JSON object'],
    ] as const) {
      const { notJudged, lines } = await ends(() => answered(text, { stop_reason: stop }));
      assert.equal(notJudged, 'invalid_output');
      assert.deepEqual(lines, [`BYOK: HK-0101: invalid answer (${why})`], `${stop}: ${text}`);
    }
  });

  it('never uses an answer that was cut, even when it holds a complete object', async () => {
    const claims = (call: StandInCall): string => JSON.stringify({ atoms: completeAtoms(call.firstUser) });
    const corrected = (call: StandInCall): string => `A draft: ${claims(call)}\nOn a second look: {"atoms":[{"atom":"decline","reason":"not-a-v`;
    for (const stop of ['max_tokens', 'length', 'model_context_window_exceeded']) {
      for (const text of [claims, corrected]) {
        const { run, notJudged, atoms } = await ends((call) => answered(text(call), { stop_reason: stop }));
        assert.equal(notJudged, 'invalid_output', stop);
        assert.equal(atoms, undefined);
        assert.match(run.stderr, /raised to Validated {2}0/);
      }
    }
    // A follow-up that was cut changes nothing either: the first answer is submitted.
    const { atoms, lines } = await ends((call) =>
      call.turn === 'hunter' ? answered(JSON.stringify({ atoms: completeAtoms(call.firstUser).slice(0, 2) })) : answered(claims(call), { stop_reason: 'max_tokens' }),
    );
    assert.equal((atoms as unknown[]).length, 2);
    assert.equal(lines.at(-1), 'BYOK: HK-0101: invalid follow-up answer (cut at the output limit; byok.max_output_tokens is 16000); the first answer is submitted');
  });

  it('takes every other stop reason for a normal end', async () => {
    for (const stop of ['end_turn', 'stop', 'stop_sequence', 'eos', 'a-reason-of-tomorrow', null]) {
      const { run, lines } = await ends((call) => ({ ...agreed(call), body: { ...(agreed(call).body as object), stop_reason: stop } }));
      assert.match(run.stderr, /raised to Validated {2}1/, String(stop));
      assert.deepEqual(lines, []);
    }
  });
});

describe('the exit status of a scan whose candidates could not be judged', () => {
  const gate = ['--fail-on', 'validated'];

  it('is 3 with --fail-on when the provider refused every call', async () => {
    for (const [script, engine] of [
      [() => KEY_REFUSED, {}],
      [() => NO_CREDIT, {}],
      // One candidate alone: its error cannot repeat, and still nothing was judged.
      [() => NO_CREDIT, { findings: candidates(1) }],
      [() => failed(429, 'rate_limit_error', 'spending limit', { 'retry-after': '3600' }), {}],
      [() => failed(500, 'api_error', 'internal error', { 'retry-after': '3600' }), {}],
    ] as Array<[StandInScript, MockOptions]>) {
      const run = await judge(script, { args: gate, engine });
      assert.equal(run.code, 3, run.stderr);
      assert.match(run.stdout, /^HunterKai mock report\n/, 'the report is still printed');
      const n = engine.findings?.length ?? 6;
      assert.deepEqual(run.said(/^hunterkai: /), [
        `hunterkai: --fail-on: ${n} candidate(s) got no full answer from the model (provider_error ${n}), so a validated finding may be missing`,
      ]);
      const other = await judge(script, { args: ['--fail-on', 'suppressed'], engine });
      assert.equal(other.code, 3, other.stderr);
      assert.deepEqual(other.said(/^hunterkai: /), [
        `hunterkai: --fail-on: none of ${n} candidate(s) could be judged, because calls to the provider failed, so this scan does not pass`,
      ]);
    }
  });

  it('is 3 as well when the budget has no room for all the retries of a provider that is down', async () => {
    // A call that fails like this may have been billed, so it keeps its whole worst case, about $0.37.
    const broken: StandInScript = () => failed(500, 'api_error', 'internal error', { 'retry-after': '0' });
    for (const [budget, sent] of [['0.5', 1], ['1', 2]] as const) {
      for (const concurrency of [1, 4]) {
        const run = await judge(broken, { args: ['--budget', budget, ...gate], byok: { concurrency } });
        assert.equal(run.calls.length, sent);
        assert.equal(run.code, 3, run.stderr);
        // With one call in flight at a time both are about the first candidate. With more, the second
        // is about another candidate or the retry of the first, whichever comes first.
        const tried = [...new Set(run.calls.map((call) => call.candidate))].sort();
        if (concurrency === 1) assert.deepEqual(tried, ['HK-0101']);
        assert.deepEqual(
          run.said(/internal error/).sort(),
          tried.map((id) => `BYOK: ${id}: provider error (Anthropic API returned HTTP 500: internal error) (hunter); the budget has no room for another try`),
        );
        assert.match(run.stderr, new RegExp(`not judged {11}6 \\(budget ${6 - tried.length}, provider_error ${tried.length}\\)`));
      }
    }
    const run = await judge(broken, { args: ['--budget', '0.5', ...gate], byok: { base_url: await unreachableProvider() } });
    assert.equal(run.code, 3, run.stderr);
    assert.deepEqual(run.said(/could not be reached/), [
      'BYOK: HK-0101: provider error (the provider could not be reached) (hunter); the budget has no room for another try',
    ]);
  });

  it('is 1 when a finding matches all the same, and 0 when the model answered or nothing was to be judged', async () => {
    assert.equal((await judge(() => KEY_REFUSED, { args: ['--fail-on', 'candidate'] })).code, 1);
    assert.equal((await judge(() => declined(), { args: gate })).code, 0);
    const some: StandInScript = (_call, index) => (index === 0 ? declined() : KEY_REFUSED);
    assert.equal((await judge(some, { args: gate })).code, 3, 'a candidate without an answer could be validated');
    assert.equal((await judge(some, { args: ['--fail-on', 'suppressed'] })).code, 0, 'one candidate was judged');
    const none = await judge(() => KEY_REFUSED, { args: gate, engine: { findings: [] } });
    assert.equal(none.code, 0);
    assert.equal(none.calls.length, 0);
  });
});
