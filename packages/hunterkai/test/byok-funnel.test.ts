import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { Budget } from '../src/byok/budget.js';
import {
  inputTokensUpperBound,
  runFunnel,
  type CandidateOutcome,
  type FunnelOptions,
  type FunnelResult,
} from '../src/byok/funnel.js';
import { worstCaseCost, type ModelPrice } from '../src/byok/prices.js';
import { SKEPTIC_SYSTEM_PROMPT, SYSTEM_PROMPT, buildUserPrompt } from '../src/byok/prompt.js';
import type { ProviderRequest } from '../src/byok/provider.js';
import { renderReceipt } from '../src/byok/receipt.js';
import { candidateLines, failedCall, failedCallCounts, renderJudgeSummary, summarizeOutcomes } from '../src/byok/summary.js';
import { NOT_JUDGED_REASONS } from '../src/types.js';
import type { RejectedAnswer } from '../src/byok/rejected.js';
import {
  FAULTS,
  FakeEngine,
  FakeProvider,
  GUARDED_CHOP_REASON,
  UNUSABLE_TEXT,
  callsUntilThreeGaveUp,
  header,
  prng,
  turnOf,
  type Fault,
} from './support/fake-provider.js';

const PRICE: ModelPrice = {
  key: 'anthropic/claude-opus-5-5',
  date: '2026-11-03',
  entry: { input: 4, output: 20, cache_read: 0.2, cache_write: 5 },
};

const MAX_OUTPUT = 2000;

function ids(n: number): string[] {
  return Array.from({ length: n }, (_v, i) => `HK-${String(i + 1).padStart(4, '0')}`);
}

/** The worst case of one first hunter call in these tests (all slices have the same size up to the id). */
async function oneWorstCase(engine: FakeEngine): Promise<number> {
  const slice = await engine.slice({ scan_id: 's-test-1', id: 'HK-0001' });
  return worstCaseCost(PRICE, inputTokensUpperBound(SYSTEM_PROMPT, buildUserPrompt(slice)), MAX_OUTPUT, 1.1);
}

interface FunnelRun {
  n?: number;
  budgetMicros?: number;
  concurrency?: number;
  engine?: FakeEngine;
  skeptic?: boolean;
  options?: Partial<FunnelOptions>;
}

type Plan = (call: number, request: ProviderRequest) => Fault;

async function funnel(
  plan: Plan,
  run: FunnelRun = {},
): Promise<{ result: FunnelResult; engine: FakeEngine; provider: FakeProvider; budget: Budget }> {
  const engine = run.engine ?? new FakeEngine();
  const provider = new FakeProvider(plan);
  const budget = new Budget(run.budgetMicros ?? 10_000_000);
  const result = await runFunnel({
    scanId: 's-test-1',
    candidates: ids(run.n ?? 5),
    engine,
    provider,
    price: PRICE,
    budget,
    maxOutputTokens: MAX_OUTPUT,
    timeoutMs: 50,
    concurrency: run.concurrency ?? 2,
    skeptic: run.skeptic ?? false,
    sleep: async () => undefined,
    ...run.options,
  });
  return { result, engine, provider, budget };
}

/** A plan by role: what the hunter's first turn, its follow-up and the skeptic do. */
function byRole(roles: { hunter?: Fault; followUp?: Fault; skeptic?: Fault }): Plan {
  return (_call, request) => {
    const turn = turnOf(request);
    if (turn === 'skeptic') return roles.skeptic ?? 'ok';
    if (turn === 'follow-up') return roles.followUp ?? 'ok';
    return roles.hunter ?? 'ok';
  };
}

/**
 * Every candidate ends in exactly one hunter state (and one skeptic state when the skeptic runs),
 * each recorded once with the engine, and spend stays in budget and adds up by role.
 */
function checkInvariants(result: FunnelResult, engine: FakeEngine, budget: Budget, n: number, skeptic = false): void {
  assert.equal(result.outcomes.length, n);
  const seen = new Set(result.outcomes.map((o) => o.id));
  assert.equal(seen.size, n, 'one outcome per candidate');
  for (const outcome of result.outcomes) {
    if (outcome.state === 'not_judged') assert.ok(NOT_JUDGED_REASONS.includes(outcome.reason));
    else assert.equal(outcome.state, 'judged');
    if (!result.engineError) {
      assert.ok(outcome.tier, 'the engine recorded a tier');
      assert.equal(outcome.skeptic !== undefined, skeptic, 'a skeptic state exactly when the skeptic runs');
    }
  }
  if (!result.engineError) {
    const hunters = engine.of('hunter');
    assert.equal(hunters.length, n, 'one hunter submission per candidate');
    assert.equal(new Set(hunters.map((s) => s.id)).size, n);
    assert.equal(engine.of('skeptic').length, skeptic ? n : 0, 'one skeptic submission per candidate when on');
    for (const submission of hunters) {
      const outcome = result.outcomes.find((o) => o.id === submission.id);
      assert.ok(outcome);
      if ('atoms' in submission) assert.equal(outcome.state, 'judged');
      else assert.equal(outcome.state === 'not_judged' && outcome.reason, submission.not_judged);
    }
  }
  assert.ok(budget.spentMicros <= budget.limitMicros, `spent ${budget.spentMicros} > budget ${budget.limitMicros}`);
  assert.equal(budget.reservedMicros, 0, 'every reservation is settled');
  const receipt = result.receipt;
  const notJudged = Object.values(receipt.notJudged).reduce((a, b) => a + b, 0);
  assert.equal(receipt.judged + notJudged, n);
  assert.equal(receipt.spentMicros, budget.spentMicros);
  assert.equal(receipt.byRole.hunter.spentMicros + receipt.byRole.skeptic.spentMicros, budget.spentMicros, 'spend adds up by role');
  assert.equal(receipt.byRole.hunter.calls + receipt.byRole.skeptic.calls, receipt.calls);
  assert.equal(receipt.overrunMicros, 0);
  if (skeptic && !result.engineError) {
    const tally = receipt.skeptic;
    assert.ok(tally);
    const skepticNotJudged = Object.values(tally.notJudged).reduce((a, b) => a + b, 0);
    assert.equal(tally.certified + tally.disputed + tally.refusedObjections + tally.noObjection + skepticNotJudged, n);
  }
  if (!skeptic) assert.equal(receipt.byRole.skeptic.calls, 0);
  checkCountsAgree(result, skeptic);
}

/**
 * The receipt, the summary and the per-candidate lines count the same outcomes: the same judged
 * and not-judged counts, the same objections, and one line per candidate not raised.
 */
function checkCountsAgree(result: FunnelResult, skeptic: boolean): void {
  const s = summarizeOutcomes(result.outcomes, skeptic);
  const receipt = result.receipt;
  assert.equal(s.candidates, receipt.candidates);
  assert.equal(s.raised + s.unconfirmed + s.objected, receipt.judged, 'judged: the summary and the receipt agree');
  for (const reason of NOT_JUDGED_REASONS) {
    assert.equal(s.notJudged.find(([r]) => r === reason)?.[1] ?? 0, receipt.notJudged[reason], `not judged (${reason})`);
  }
  const notJudged = s.notJudged.reduce((sum, [, k]) => sum + k, 0);
  assert.equal(s.raised + s.unconfirmed + s.objected + notJudged, result.outcomes.length, 'every candidate counted once');
  const lines = candidateLines(result.outcomes, Number.MAX_SAFE_INTEGER);
  assert.equal(lines.length, s.unconfirmed + s.objected + notJudged, 'one line per candidate not raised');
  assert.equal(lines.filter((l) => / not judged \(/.test(l)).length, notJudged);
  assert.equal(lines.filter((l) => / judged, not raised \(/.test(l)).length, s.unconfirmed);
  if (receipt.skeptic) {
    assert.equal(receipt.skeptic.certified, s.objected + s.notJudgedObjected, 'certified objections');
    assert.equal(receipt.skeptic.disputed, s.disputed, 'disputes');
    assert.equal(receipt.skeptic.refusedObjections, s.refusedObjections, 'refused objections');
  }
}

function only(result: FunnelResult): CandidateOutcome {
  const [outcome] = result.outcomes;
  assert.ok(outcome);
  return outcome;
}

describe('BYOK funnel', () => {
  it('judges every candidate when nothing fails', async () => {
    const { result, engine, budget, provider } = await funnel(() => 'ok', { n: 6 });
    checkInvariants(result, engine, budget, 6);
    assert.ok(result.outcomes.every((o) => o.state === 'judged' && o.tier === 'validated'));
    assert.equal(provider.calls.length, 6, 'a complete answer is not asked again');
    const submission = engine.submissions[0];
    assert.ok(submission && 'atoms' in submission);
    assert.equal(submission.judge.kind, 'byok');
    assert.equal(submission.judge.role, 'hunter');
    assert.equal(submission.judge.prompt, 'hunter-v5');
    assert.equal(submission.usage?.cost_is_upper_bound, false);
    assert.ok((submission.usage?.cost_usd ?? 0) > 0);
    assert.ok(budget.spentMicros > 0);
    assert.equal(result.receipt.followUps, 0);
    assert.equal(result.receipt.skeptic, null);
  });

  const single: Array<[Fault, string, 'none' | 'usage' | 'reservation']> = [
    ['429', 'provider_error', 'none'],
    ['529', 'provider_error', 'none'],
    ['500', 'provider_error', 'reservation'],
    ['network', 'provider_error', 'reservation'],
    ['refusal', 'refused', 'usage'],
    ['invalid-json', 'invalid_output', 'usage'],
    ['cut-at-length', 'invalid_output', 'usage'],
    ['two-objects', 'invalid_output', 'usage'],
    ['cut-stream', 'provider_error', 'reservation'],
    ['timeout', 'timeout', 'reservation'],
  ];
  for (const [fault, reason, billing] of single) {
    it(`ends a candidate whose calls all fail with ${fault} as not_judged: ${reason}`, async () => {
      const { result, engine, budget, provider } = await funnel(() => fault, { n: 1, concurrency: 1 });
      checkInvariants(result, engine, budget, 1);
      const outcome = only(result);
      assert.deepEqual(outcome.state === 'not_judged' && outcome.reason, reason);
      assert.equal(outcome.tier, 'candidate', 'a candidate not judged stays a candidate');
      const retried = fault === '429' || fault === '529' || fault === '500' || fault === 'network';
      assert.equal(provider.calls.length, retried ? 4 : 1, 'three retries, only after rate limits, overloads, server and network errors');
      if (billing === 'none') assert.equal(budget.spentMicros, 0, 'a rejected call costs nothing');
      if (billing === 'reservation') {
        const worst = await oneWorstCase(engine);
        assert.equal(budget.spentMicros, worst * provider.calls.length, 'a call that may be billed keeps its worst case');
        assert.ok(result.receipt.upperBoundMicros > 0);
        const submission = engine.submissions[0];
        assert.ok(submission?.usage?.cost_is_upper_bound, 'the submission says its cost is an upper bound');
        assert.equal(Math.round((submission.usage?.cost_usd ?? 0) * 1_000_000), budget.spentMicros, 'every billed call is in the usage');
      }
      if (billing === 'usage') {
        assert.ok(budget.spentMicros > 0 && budget.spentMicros < (await oneWorstCase(engine)));
      }
    });
  }

  it('recovers after a rate limit', async () => {
    const { result, engine, budget, provider } = await funnel((call) => (call === 0 ? '429' : 'ok'), { n: 1, concurrency: 1 });
    checkInvariants(result, engine, budget, 1);
    assert.equal(only(result).state, 'judged');
    assert.equal(provider.calls.length, 2);
    assert.equal(result.receipt.retries, 1);
    assert.equal(result.receipt.byRole.hunter.retries, 1);
  });

  it('accepts a fenced decline answer, does not ask again, and leaves the candidate listed', async () => {
    const { result, engine, budget, provider } = await funnel(() => 'decline', { n: 2 });
    checkInvariants(result, engine, budget, 2);
    assert.equal(provider.calls.length, 2, 'a decline is a complete answer');
    for (const o of result.outcomes) {
      assert.ok(o.state === 'judged' && o.declined);
      assert.equal(o.tier, 'candidate');
      assert.equal(o.blockingCause, 'judge-unconfirmed');
      assert.deepEqual(o.missing, []);
    }
  });

  it('sends nothing when no worst case fits in the budget', async () => {
    const engine = new FakeEngine();
    const slice = await engine.slice({ scan_id: 's-test-1', id: 'HK-0001' });
    // The skeptic's prompt is shorter than the hunter's: neither fits.
    const skeptic = worstCaseCost(PRICE, inputTokensUpperBound(SKEPTIC_SYSTEM_PROMPT, buildUserPrompt(slice)), MAX_OUTPUT, 1.1);
    const worst = Math.min(await oneWorstCase(engine), skeptic);
    const { result, budget, provider } = await funnel(() => 'ok', { n: 4, budgetMicros: worst - 1, engine, skeptic: true });
    checkInvariants(result, engine, budget, 4, true);
    assert.equal(provider.calls.length, 0);
    assert.ok(result.outcomes.every((o) => o.state === 'not_judged' && o.reason === 'budget'));
    assert.ok(result.outcomes.every((o) => o.skeptic?.state === 'not_judged' && o.skeptic.reason === 'budget'));
    assert.equal(budget.spentMicros, 0);
  });

  it('never exceeds the budget with many calls in flight', async () => {
    const worst = await oneWorstCase(new FakeEngine());
    for (const fault of ['ok', 'partial', 'timeout', '500'] as const) {
      for (const skeptic of [false, true]) {
        const { result, engine, budget } = await funnel(() => fault, { n: 30, concurrency: 8, budgetMicros: worst * 3 + 17, skeptic });
        checkInvariants(result, engine, budget, 30, skeptic);
        // Calls that may have been billed keep their worst case: the budget runs out.
        if (fault === 'timeout' || fault === '500') {
          assert.ok(result.outcomes.some((o) => o.state === 'not_judged' && o.reason === 'budget'), `${fault} ${skeptic}`);
        }
      }
    }
  });

  it('blames the provider, not the budget, when a failed call leaves no room to try it again', async () => {
    const worst = await oneWorstCase(new FakeEngine());
    for (const [fault, kind, message] of [
      ['500', 'server_error', 'HTTP 500'],
      ['network', 'network', 'the provider cannot be reached'],
    ] as const) {
      // Room for one, two or three of the four tries: the third failure opens the breaker as well.
      for (const tries of [1, 2, 3]) {
        const events: string[] = [];
        const { result, engine, budget, provider } = await funnel(() => fault, {
          n: 4,
          concurrency: 1,
          budgetMicros: worst * tries + 17,
          options: { onEvent: (line) => events.push(line) },
        });
        checkInvariants(result, engine, budget, 4);
        assert.equal(provider.calls.length, tries);
        const [first, ...others] = result.outcomes;
        assert.ok(first?.state === 'not_judged');
        assert.deepEqual([first.reason, first.detail, first.blockingCause], ['provider_error', kind, 'not-judged']);
        assert.ok(others.every((o) => o.state === 'not_judged' && o.reason === 'budget'), 'no call about them was sent');
        assert.deepEqual(
          events.filter((line) => line.includes('provider error')),
          [`HK-0001: provider error (${message}) (hunter); the budget has no room for another try`],
        );
      }
    }
  });

  it('does so for a rate limit, a follow-up and the skeptic too', async () => {
    const worst = await oneWorstCase(new FakeEngine());
    // A rate limit costs nothing, but the call about the next candidate then takes the room.
    const limited = await funnel((call) => (call === 0 ? '429' : 'timeout'), { n: 3, concurrency: 2, budgetMicros: worst + 17 });
    checkInvariants(limited.result, limited.engine, limited.budget, 3);
    assert.equal(limited.provider.calls.length, 2);
    assert.deepEqual(
      limited.result.outcomes.map((o) => o.state === 'not_judged' && [o.reason, o.detail]),
      [['provider_error', 'rate_limited'], ['timeout', undefined], ['budget', 'the worst case of this call does not fit in what is left of the budget']],
    );

    // Room for the first turn at what it costs and for one try of the call after it, not for two.
    const budgetMicros = Math.floor(worst * 1.5);
    const events: string[] = [];
    const onEvent = (line: string): number => events.push(line);
    const asked = await funnel(byRole({ hunter: 'partial', followUp: '500' }), { n: 1, concurrency: 1, budgetMicros, options: { onEvent } });
    checkInvariants(asked.result, asked.engine, asked.budget, 1);
    assert.equal(asked.provider.callsOf('follow-up').length, 1);
    assert.ok(events.includes('HK-0001: the follow-up was not answered (provider_error); the first answer is submitted'), events.join('\n'));
    const doubted = await funnel(byRole({ skeptic: '500' }), { n: 1, concurrency: 1, budgetMicros, skeptic: true, options: { onEvent } });
    checkInvariants(doubted.result, doubted.engine, doubted.budget, 1, true);
    assert.equal(doubted.provider.callsOf('skeptic').length, 1);
    assert.deepEqual(only(doubted.result).skeptic, { state: 'not_judged', reason: 'provider_error', detail: 'server_error' });
    assert.ok(events.includes('HK-0001: provider error (HTTP 500) (skeptic); the budget has no room for another try'), events.join('\n'));
  });

  it('keeps every invariant under random faults, budgets, roles and concurrency', async () => {
    const engine0 = new FakeEngine();
    const worst = await oneWorstCase(engine0);
    for (let seed = 1; seed <= 60; seed++) {
      const random = prng(seed);
      const n = 1 + Math.floor(random() * 25);
      const budgetMicros = Math.floor(random() * worst * 30);
      const concurrency = 1 + Math.floor(random() * 6);
      const skeptic = random() < 0.5;
      const engine = new FakeEngine();
      if (random() < 0.3) engine.failKinds.add('reaches_position');
      for (const id of ids(n)) if (random() < 0.3) engine.guarded.add(id);
      if (random() < 0.5) engine.certifies = (_id, _node, mechanism) => mechanism === 'guard';
      const provider = new FakeProvider(() => FAULTS[Math.floor(random() * FAULTS.length)] as Fault);
      const budget = new Budget(budgetMicros);
      const result = await runFunnel({
        scanId: 's-test-1',
        candidates: ids(n),
        engine,
        provider,
        price: PRICE,
        budget,
        maxOutputTokens: MAX_OUTPUT,
        timeoutMs: 20,
        concurrency,
        skeptic,
        sleep: async () => undefined,
      });
      checkInvariants(result, engine, budget, n, skeptic);
      assert.ok(result.receipt.followUps <= n, 'at most one follow-up turn per candidate');
    }
  });

  it('sends nothing after three candidates whose calls all end overloaded, in whatever order the calls come', async () => {
    const lengths = new Set<number>();
    for (let seed = 1; seed <= 100; seed++) {
      const random = prng(seed);
      const aWhile = async (): Promise<void> => {
        for (let turns = Math.floor(random() * 30); turns > 0; turns--) await new Promise((resolve) => setImmediate(resolve));
      };
      const engine = new FakeEngine();
      const slice = engine.slice.bind(engine);
      engine.slice = (params) => aWhile().then(() => slice(params));
      const { result, provider, budget } = await funnel(() => '529', { n: 13, concurrency: 4, engine, options: { sleep: aWhile } });
      checkInvariants(result, engine, budget, 13);
      const about = provider.calls.map((request) => header(request.user).witness);
      assert.equal(about.length, callsUntilThreeGaveUp(about), about.join(' '));
      assert.equal(budget.spentMicros, 0);
      lengths.add(about.length);
    }
    assert.ok(lengths.size > 1, 'the other candidates get more or fewer calls before the last one');
  });

  it('cancels the remaining candidates when the user aborts', async () => {
    const abort = new AbortController();
    const engine = new FakeEngine();
    const provider = new FakeProvider((call) => {
      if (call === 1) setImmediate(() => abort.abort());
      return call === 0 ? 'ok' : 'hang-until-cancel';
    });
    const budget = new Budget(10_000_000);
    const result = await runFunnel({
      scanId: 's-test-1',
      candidates: ids(6),
      engine,
      provider,
      price: PRICE,
      budget,
      maxOutputTokens: MAX_OUTPUT,
      timeoutMs: 60_000,
      concurrency: 1,
      signal: abort.signal,
      sleep: async () => undefined,
    });
    checkInvariants(result, engine, budget, 6);
    assert.equal(result.outcomes[0]?.state, 'judged');
    assert.ok(result.outcomes.slice(1).every((o) => o.state === 'not_judged' && o.reason === 'cancelled'));
    assert.equal(provider.calls.length, 2, 'nothing is sent after the cancel');
  });

  it('cancels the skeptic too, and still records one skeptic state per candidate', async () => {
    const abort = new AbortController();
    const engine = new FakeEngine();
    const provider = new FakeProvider((call) => {
      if (call === 2) setImmediate(() => abort.abort());
      return call < 2 ? 'ok' : 'hang-until-cancel';
    });
    const budget = new Budget(10_000_000);
    const result = await runFunnel({
      scanId: 's-test-1',
      candidates: ids(4),
      engine,
      provider,
      price: PRICE,
      budget,
      maxOutputTokens: MAX_OUTPUT,
      timeoutMs: 60_000,
      concurrency: 1,
      skeptic: true,
      signal: abort.signal,
      sleep: async () => undefined,
    });
    checkInvariants(result, engine, budget, 4, true);
    assert.equal(result.outcomes[0]?.skeptic?.state, 'no_objection');
    assert.ok(result.outcomes.slice(1).every((o) => o.skeptic?.state === 'not_judged' && o.skeptic.reason === 'cancelled'));
    assert.equal(provider.calls.length, 3, 'nothing is sent after the cancel');
  });

  it('stops when the engine fails, and still gives every candidate one state', async () => {
    const engine = new FakeEngine();
    engine.failSubmitAfter = 2;
    const provider = new FakeProvider(() => 'ok');
    const budget = new Budget(10_000_000);
    const result = await runFunnel({
      scanId: 's-test-1',
      candidates: ids(6),
      engine,
      provider,
      price: PRICE,
      budget,
      maxOutputTokens: MAX_OUTPUT,
      timeoutMs: 1000,
      concurrency: 1,
      skeptic: true,
      sleep: async () => undefined,
    });
    assert.ok(result.engineError);
    assert.equal(result.outcomes.length, 6);
    assert.equal(new Set(result.outcomes.map((o) => o.id)).size, 6);
    assert.equal(budget.reservedMicros, 0);
    assert.ok(budget.spentMicros <= budget.limitMicros);
    // The first candidate's two calls, then the second's two (sent together) before its record fails.
    assert.ok(provider.calls.length <= 4);
    assert.equal(engine.submissions.length, 2);
  });

  it('renders a receipt with measurements only', async () => {
    const { result } = await funnel((call) => (call % 2 === 0 ? 'ok' : 'timeout'), { n: 4, concurrency: 1 });
    const text = renderReceipt(result.receipt);
    assert.match(text, /cost receipt \(anthropic\/claude-opus-5-5, prices dated 2026-11-03, USD\)/);
    assert.match(text, /candidates {4}4: judged 2, not judged 2 \(timeout 2\)/);
    assert.match(text, /includes an upper bound/);
    assert.ok(!/precision|recall|%/.test(text));
    assert.ok(!/skeptic/.test(text), 'no skeptic line when the skeptic did not run');
  });
});

describe('BYOK unusable answers', () => {
  /** A funnel run that collects its events and the answers it could not use. */
  async function collecting(plan: Plan, run: FunnelRun = {}) {
    const events: string[] = [];
    const rejected: RejectedAnswer[] = [];
    const out = await funnel(plan, {
      n: 1,
      concurrency: 1,
      ...run,
      options: { onEvent: (line) => events.push(line), onRejected: (answer) => rejected.push(answer) },
    });
    return { ...out, events, rejected };
  }

  for (const fault of ['invalid-json', 'cut-at-length'] as const) {
    it(`says an answer cut at the output limit was cut (${fault})`, async () => {
      const { result, engine, budget, events, rejected } = await collecting(() => fault);
      checkInvariants(result, engine, budget, 1);
      const outcome = only(result);
      assert.ok(outcome.state === 'not_judged' && outcome.reason === 'invalid_output', JSON.stringify(outcome));
      assert.equal(outcome.detail, `cut at the output limit; byok.max_output_tokens is ${MAX_OUTPUT}`);
      assert.ok(events.includes(`HK-0001: invalid answer (${outcome.detail})`), events.join('\n'));
      assert.equal(rejected.length, 1);
      assert.equal(rejected[0]?.stopReason, fault === 'invalid-json' ? 'max_tokens' : 'length');
      assert.equal(rejected[0]?.reason, outcome.detail);
    });
  }

  it('hands every answer it cannot use to the store, and to nothing else', async () => {
    const { result, engine, budget, events, rejected } = await collecting(
      byRole({ hunter: 'partial', followUp: 'two-objects', skeptic: 'two-objects' }),
      { skeptic: true },
    );
    checkInvariants(result, engine, budget, 1, true);
    const outcome = only(result);
    assert.ok(outcome.state === 'judged' && outcome.followUp === 'not_answered');
    assert.ok(outcome.skeptic?.state === 'not_judged' && outcome.skeptic.reason === 'invalid_output');
    assert.equal(outcome.skeptic.detail, '2 JSON objects');
    assert.deepEqual(
      rejected.map((r) => [r.role, r.turn, r.reason]).sort(),
      [
        ['hunter', 'follow-up', '2 JSON objects'],
        ['skeptic', 'first', '2 JSON objects'],
      ],
    );
    assert.ok(rejected.every((r) => r.text.includes(UNUSABLE_TEXT)));
    for (const line of events) assert.ok(!line.includes(UNUSABLE_TEXT), line);
    assert.ok(!JSON.stringify(engine.submissions).includes(UNUSABLE_TEXT), 'nothing of it reaches the engine');
  });

  it('keeps the atoms of an answer the engine refused', async () => {
    const engine = new FakeEngine();
    engine.refuseAtomsOf.add('HK-0001');
    const { result, rejected } = await collecting(() => 'ok', { engine });
    const outcome = only(result);
    assert.ok(outcome.state === 'not_judged' && outcome.reason === 'invalid_output');
    assert.equal(rejected.length, 1);
    assert.match(rejected[0]?.reason ?? '', /^the engine refused the answer: /);
    assert.deepEqual(Object.keys(JSON.parse(rejected[0]?.text ?? '{}') as object), ['atoms']);
  });

  it('runs on when the store fails', async () => {
    const { result } = await funnel(() => 'two-objects', {
      n: 2,
      options: {
        onRejected: () => {
          throw new Error('disk full');
        },
      },
    });
    assert.ok(result.outcomes.every((o) => o.state === 'not_judged' && o.reason === 'invalid_output'));
  });
});

describe('BYOK follow-up turn', () => {
  it('asks once more for the load-bearing atoms an answer left out, in the same conversation', async () => {
    const { result, engine, budget, provider } = await funnel(byRole({ hunter: 'partial', followUp: 'ok' }), { n: 1, concurrency: 1 });
    checkInvariants(result, engine, budget, 1);
    assert.equal(provider.calls.length, 2);
    const [first, second] = provider.calls;
    assert.ok(first && second);
    assert.equal(first.previous, undefined);
    assert.deepEqual(
      second.previous?.map((t) => t.role),
      ['user', 'assistant'],
      'the follow-up carries the first question and the answer',
    );
    assert.equal(second.previous?.[0]?.content, first.user);
    // It names each missing atom with its exact shape and the ids to cite.
    assert.match(second.user, /does not hold source_controlled, reaches_position/);
    assert.ok(
      second.user.includes('{"atom":"source_controlled","source":{"scan_id":"s-test-1","node":10},"spec_atom":"test.source"}'),
      second.user,
    );
    assert.ok(second.user.includes('{"atom":"reaches_position","sink":{"scan_id":"s-test-1","node":11},"position":"query-text"}'));
    assert.ok(!second.user.includes('"atom":"flows"'), 'atoms already claimed are not asked for');
    const outcome = only(result);
    assert.ok(outcome.state === 'judged');
    assert.equal(outcome.followUp, 'answered');
    assert.equal(outcome.tier, 'validated');
    assert.deepEqual(outcome.missing, []);
    // Both calls are priced, booked and in the one submission's usage.
    assert.equal(result.receipt.followUps, 1);
    assert.equal(result.receipt.byRole.hunter.calls, 2);
    const submission = engine.of('hunter')[0];
    assert.ok(submission && 'atoms' in submission);
    assert.equal(submission.atoms.length, 4);
    const tokens = provider.calls.reduce((sum, r) => sum + provider.usage(r).inputTokens, 0);
    assert.equal(submission.usage?.input_tokens, tokens);
    assert.equal(Math.round((submission.usage?.cost_usd ?? 0) * 1_000_000), budget.spentMicros);
  });

  it('asks only once: an answer still incomplete is submitted and stays a listed candidate', async () => {
    const { result, engine, budget, provider } = await funnel(byRole({ hunter: 'partial', followUp: 'partial' }), { n: 1, concurrency: 1 });
    checkInvariants(result, engine, budget, 1);
    assert.equal(provider.calls.length, 2, 'never a third turn');
    const outcome = only(result);
    assert.ok(outcome.state === 'judged');
    assert.equal(outcome.tier, 'candidate');
    assert.equal(outcome.blockingCause, 'judge-unconfirmed');
    assert.deepEqual(outcome.missing, ['source_controlled', 'reaches_position']);
  });

  for (const [fault, why, failure] of [
    ['timeout', 'a timeout', 'timeout'],
    ['500', 'server errors', 'provider_error'],
    ['invalid-json', 'an invalid answer', undefined],
    ['refusal', 'a refusal', undefined],
  ] as const) {
    it(`submits the first answer when the follow-up ends in ${why}`, async () => {
      const { result, engine, budget } = await funnel(byRole({ hunter: 'partial', followUp: fault }), { n: 1, concurrency: 1 });
      checkInvariants(result, engine, budget, 1);
      const outcome = only(result);
      assert.ok(outcome.state === 'judged', JSON.stringify(outcome));
      assert.equal(outcome.followUp, 'not_answered');
      assert.equal(failedCall(outcome), failure);
      assert.equal(outcome.blockingCause, 'judge-unconfirmed');
      const submission = engine.of('hunter')[0];
      assert.ok(submission && 'atoms' in submission);
      assert.equal(submission.atoms.length, 2, 'the first answer');
    });
  }

  it('submits the first answer when the follow-up does not fit in the budget', async () => {
    const engine = new FakeEngine();
    const worst = await oneWorstCase(engine);
    const { result, budget, provider } = await funnel(byRole({ hunter: 'partial' }), {
      n: 1,
      concurrency: 1,
      engine,
      budgetMicros: worst + 1,
    });
    checkInvariants(result, engine, budget, 1);
    assert.equal(provider.calls.length, 1, 'the follow-up was not sent');
    assert.equal(result.receipt.followUps, 0);
    const outcome = only(result);
    assert.ok(outcome.state === 'judged' && outcome.followUp === 'not_answered');
    assert.equal(failedCall(outcome), undefined, 'the budget is a limit the user set');
  });

  it('a follow-up that declines leaves the candidate listed, judged and not raised', async () => {
    const { result } = await funnel(byRole({ hunter: 'partial', followUp: 'decline' }), { n: 1, concurrency: 1 });
    const outcome = only(result);
    assert.ok(outcome.state === 'judged' && outcome.declined);
    assert.equal(outcome.tier, 'candidate');
    assert.equal(outcome.blockingCause, 'judge-unconfirmed');
  });

  it('reports the kinds of atoms the engine refused', async () => {
    const engine = new FakeEngine();
    engine.failKinds.add('reaches_position');
    const { result } = await funnel(() => 'ok', { n: 1, engine });
    const outcome = only(result);
    assert.ok(outcome.state === 'judged');
    assert.deepEqual(outcome.refused, ['reaches_position']);
    assert.equal(outcome.tier, 'candidate', 'a refused load-bearing atom never hides the candidate');
    assert.equal(outcome.blockingCause, 'judge-unconfirmed');
  });
});

describe('BYOK skeptic', () => {
  it('an objection the engine cannot certify is a dispute: the finding keeps its tier and stays listed', async () => {
    const events: string[] = [];
    const { result, engine, budget, provider } = await funnel(byRole({ skeptic: 'object' }), {
      n: 1,
      skeptic: true,
      options: { onEvent: (line) => events.push(line) },
    });
    checkInvariants(result, engine, budget, 1, true);
    assert.equal(provider.callsOf('skeptic').length, 1);
    assert.equal(provider.callsOf('skeptic')[0]?.system, SKEPTIC_SYSTEM_PROMPT);
    const outcome = only(result);
    assert.equal(outcome.tier, 'validated', 'a dispute never hides the finding');
    assert.equal(outcome.blockingCause, undefined);
    assert.deepEqual(outcome.skeptic, {
      state: 'disputed',
      node: 11,
      mechanism: 'sink-not-dangerous',
      reason: 'no recorded fact shows that this node stops the flow',
      location: { path: 'app/views.py', line: 7 },
    });
    assert.ok(events.some((e) => /HK-0001: the skeptic disputed the finding \(sink-not-dangerous\) at node 11; the engine could not certify it/.test(e)), events.join('\n'));
    const submission = engine.of('skeptic')[0];
    assert.ok(submission && 'atoms' in submission);
    assert.deepEqual(submission.judge, { kind: 'byok', role: 'skeptic', provider: 'anthropic', model: 'claude-opus-5-5', prompt: 'skeptic-v4' });
    assert.ok(submission.usage && submission.usage.cost_usd > 0, "the skeptic's call is journaled");
    assert.equal(result.receipt.skeptic?.disputed, 1);
    assert.equal(result.receipt.skeptic?.certified, 0);
    assert.equal(result.receipt.byRole.skeptic.calls, 1);
    assert.match(renderReceipt(result.receipt), /skeptic {7}0 objections certified, 1 disputed, 0 refused, 0 no objection, not judged 0/);
    assert.match(renderReceipt(result.receipt), /by role {7}hunter 1 \(0 follow-up turns\), skeptic 1/);
  });

  it('an objection the engine certifies makes the finding Unresolved', async () => {
    const engine = new FakeEngine();
    engine.guarded.add('HK-0001');
    engine.certifies = (_id, node, mechanism) => mechanism === 'guard' && node === 12;
    const { result, budget } = await funnel(byRole({ skeptic: 'object-guard' }), { n: 1, skeptic: true, engine });
    checkInvariants(result, engine, budget, 1, true);
    const outcome = only(result);
    assert.equal(outcome.tier, 'unresolved');
    assert.equal(outcome.blockingCause, 'judge-objection');
    assert.equal(outcome.skeptic?.state, 'certified');
    assert.equal(result.receipt.skeptic?.certified, 1);
    assert.match(renderReceipt(result.receipt), /skeptic {7}1 objection certified, 0 disputed/);
  });

  it('an objection off the evidence path is submitted, refused by the engine and recorded', async () => {
    const { result, engine, budget } = await funnel(byRole({ skeptic: 'object-off-chop' }), { n: 1, skeptic: true });
    checkInvariants(result, engine, budget, 1, true);
    const outcome = only(result);
    assert.equal(outcome.tier, 'validated', 'a refused objection changes nothing');
    assert.equal(outcome.skeptic?.state, 'refused');
    assert.match(outcome.skeptic?.state === 'refused' ? outcome.skeptic.reason : '', /not a node of this scan/);
    assert.equal(engine.of('skeptic').length, 1, 'the refused objection reached the engine');
    assert.equal(result.receipt.skeptic?.refusedObjections, 1);
  });

  it('no objection gives the hunter its outcome', async () => {
    const { result } = await funnel(() => 'ok', { n: 2, skeptic: true });
    assert.ok(result.outcomes.every((o) => o.tier === 'validated' && o.skeptic?.state === 'no_objection'));
    assert.equal(result.receipt.skeptic?.noObjection, 2);
  });

  it('an invalid or refused skeptic answer is recorded as not judged and changes nothing', async () => {
    for (const [fault, reason] of [
      ['invalid-json', 'invalid_output'],
      ['refusal', 'refused'],
      ['partial', 'invalid_output'],
      ['timeout', 'timeout'],
    ] as const) {
      const { result, engine, budget } = await funnel(byRole({ skeptic: fault }), { n: 1, skeptic: true });
      checkInvariants(result, engine, budget, 1, true);
      const outcome = only(result);
      assert.equal(outcome.tier, 'validated', fault);
      assert.deepEqual(outcome.skeptic?.state === 'not_judged' && outcome.skeptic.reason, reason, fault);
      const submission = engine.of('skeptic')[0];
      assert.ok(submission && 'not_judged' in submission && submission.not_judged === reason);
    }
  });

  it('runs after a hunter that did not judge, and hides the finding only with a certified objection', async () => {
    for (const certify of [false, true]) {
      const engine = new FakeEngine();
      engine.guarded.add('HK-0001');
      if (certify) engine.certifies = () => true;
      const { result, budget } = await funnel(byRole({ hunter: 'refusal', skeptic: 'object-guard' }), { n: 1, skeptic: true, engine });
      checkInvariants(result, engine, budget, 1, true);
      const outcome = only(result);
      assert.ok(outcome.state === 'not_judged' && outcome.reason === 'refused');
      assert.equal(outcome.tier, certify ? 'unresolved' : 'candidate');
      assert.equal(outcome.skeptic?.state, certify ? 'certified' : 'disputed');
    }
  });

  it('keeps a complete claim a candidate when the chop holds checks, and says so', async () => {
    const engine = new FakeEngine();
    engine.guarded.add('HK-0001');
    const { result, budget } = await funnel(() => 'ok', { n: 2, engine });
    checkInvariants(result, engine, budget, 2);
    const [held, raised] = result.outcomes;
    assert.ok(held?.state === 'judged');
    assert.equal(held.tier, 'candidate');
    assert.equal(held.blockingCause, 'judge-unconfirmed');
    assert.deepEqual(held.guardedChop, { guards: 1, reason: GUARDED_CHOP_REASON });
    assert.deepEqual(held.refused, []);
    assert.deepEqual(held.missing, []);
    assert.equal(raised?.tier, 'validated');
    assert.deepEqual(candidateLines(result.outcomes), [`HK-0001 judged, not raised (${GUARDED_CHOP_REASON})`]);
  });

  it('shares the budget with the hunter: spend stays within it and is booked by role', async () => {
    const engine = new FakeEngine();
    const worst = await oneWorstCase(engine);
    // Room for a few calls of each role, not for every call of eight candidates.
    const { result, budget, provider } = await funnel(() => 'ok', { n: 8, concurrency: 1, engine, skeptic: true, budgetMicros: worst * 2 + 100 });
    checkInvariants(result, engine, budget, 8, true);
    assert.equal(provider.callsOf('hunter').length + provider.callsOf('skeptic').length, provider.calls.length);
    assert.ok(result.receipt.byRole.hunter.spentMicros > 0 && result.receipt.byRole.skeptic.spentMicros > 0);
    assert.ok(result.outcomes.some((o) => o.skeptic?.state === 'not_judged' && o.skeptic.reason === 'budget'));
  });

  it('lets a call that does not fit wait for the calls in flight, instead of giving up', async () => {
    const engine = new FakeEngine();
    const worst = await oneWorstCase(engine);
    // Room for three worst cases at once, and four calls in flight; each call settles far below
    // its worst case, so every call fits once another has settled.
    const { result, budget, provider } = await funnel(() => 'ok', { n: 4, concurrency: 4, engine, skeptic: true, budgetMicros: worst * 3 + 100 });
    checkInvariants(result, engine, budget, 4, true);
    assert.ok(result.outcomes.every((o) => o.state === 'judged' && o.skeptic?.state === 'no_objection'));
    assert.equal(provider.calls.length, 8);
    assert.ok(budget.spentMicros <= budget.limitMicros);
  });

  it('shares the calls in flight with the hunter', async () => {
    let inFlight = 0;
    let most = 0;
    const engine = new FakeEngine();
    const provider = new FakeProvider(() => 'ok');
    const complete = provider.complete.bind(provider);
    provider.complete = async (request) => {
      inFlight += 1;
      most = Math.max(most, inFlight);
      await new Promise((r) => setTimeout(r, 2));
      try {
        return await complete(request);
      } finally {
        inFlight -= 1;
      }
    };
    const budget = new Budget(10_000_000);
    const result = await runFunnel({
      scanId: 's-test-1',
      candidates: ids(8),
      engine,
      provider,
      price: PRICE,
      budget,
      maxOutputTokens: MAX_OUTPUT,
      timeoutMs: 1000,
      concurrency: 3,
      skeptic: true,
      sleep: async () => undefined,
    });
    checkInvariants(result, engine, budget, 8, true);
    assert.ok(most <= 3, `at most 3 calls in flight, saw ${most}`);
    assert.equal(provider.calls.length, 16);
  });

  it('an objection citing another or a malformed scan id is not judged, and the run goes on', async () => {
    const candidateOf = (request: ProviderRequest): string =>
      /^candidate: (.+)$/m.exec(request.previous?.[0]?.content ?? request.user)?.[1] ?? '';
    const plan: Plan = (_call, request) =>
      turnOf(request) === 'skeptic' && candidateOf(request) === 'HK-0001' ? 'object-bad-scan-id' : 'ok';
    const { result, engine, budget, provider } = await funnel(plan, { n: 2, concurrency: 1, skeptic: true });
    assert.equal(result.engineError, undefined, 'one bad answer never ends the run');
    checkInvariants(result, engine, budget, 2, true);
    assert.equal(provider.calls.length, 4, 'both candidates are judged by both roles');
    const [first, second] = result.outcomes;
    assert.equal(first?.tier, 'validated', 'the hunter outcome stands');
    assert.ok(first?.skeptic?.state === 'not_judged' && first.skeptic.reason === 'invalid_output', JSON.stringify(first));
    assert.match(first.skeptic.detail ?? '', /cites another scan/);
    const recorded = engine.of('skeptic').find((s) => s.id === 'HK-0001');
    assert.ok(recorded && 'not_judged' in recorded && recorded.not_judged === 'invalid_output');
    assert.equal(second?.tier, 'validated');
    assert.equal(second?.skeptic?.state, 'no_objection');
  });
});

describe('BYOK engine refusals', () => {
  it('an answer the engine refuses as invalid params is recorded as not judged, and the run goes on', async () => {
    const engine = new FakeEngine();
    engine.refuseAtomsOf.add('HK-0001');
    const events: string[] = [];
    const { result, budget, provider } = await funnel(() => 'ok', {
      n: 3,
      concurrency: 1,
      engine,
      skeptic: true,
      options: { onEvent: (line) => events.push(line) },
    });
    assert.equal(result.engineError, undefined);
    checkInvariants(result, engine, budget, 3, true);
    assert.equal(provider.calls.length, 6, 'every candidate is judged by both roles');
    const [first, ...rest] = result.outcomes;
    assert.ok(first?.state === 'not_judged' && first.reason === 'invalid_output', JSON.stringify(first));
    assert.match(first.detail ?? '', /the engine refused the answer/);
    assert.equal(first.tier, 'candidate', 'the candidate stays listed');
    assert.ok(first.skeptic?.state === 'not_judged' && first.skeptic.reason === 'invalid_output');
    const hunter = engine.of('hunter').find((s) => s.id === 'HK-0001');
    assert.ok(hunter && 'not_judged' in hunter && hunter.not_judged === 'invalid_output', 'the refusal is recorded');
    assert.ok(hunter.usage && hunter.usage.cost_usd > 0, 'with what the call cost');
    assert.ok(rest.every((o) => o.state === 'judged' && o.tier === 'validated'));
    assert.ok(events.some((e) => /HK-0001: the engine refused the hunter's answer/.test(e)), events.join('\n'));
    assert.equal(result.receipt.notJudged.invalid_output, 1);
  });

  it('stops when the engine refuses even the not-judged record', async () => {
    const engine = new FakeEngine();
    engine.refuseAllOf.add('HK-0001');
    const { result, provider } = await funnel(() => 'ok', { n: 3, concurrency: 1, engine });
    assert.ok(result.engineError);
    assert.equal(result.outcomes.length, 3);
    assert.equal(provider.calls.length, 1, 'nothing is sent after the engine failed');
    assert.equal(engine.submissions.length, 0);
  });
});

describe('BYOK summary', () => {
  it('counts every outcome once, with the refused and missing atom kinds', async () => {
    const engine = new FakeEngine();
    const plan: Plan = (_call, request) => {
      const id = /^candidate: (.+)$/m.exec(request.previous?.[0]?.content ?? request.user)?.[1] ?? '';
      const turn = turnOf(request);
      const table: Record<string, { hunter: Fault; followUp?: Fault; skeptic: Fault }> = {
        'HK-0001': { hunter: 'ok', skeptic: 'ok' },
        'HK-0002': { hunter: 'partial', followUp: 'partial', skeptic: 'ok' },
        'HK-0003': { hunter: 'ok', skeptic: 'object' },
        'HK-0004': { hunter: 'decline', skeptic: 'ok' },
        'HK-0005': { hunter: 'timeout', skeptic: 'object-off-chop' },
        'HK-0006': { hunter: 'ok', skeptic: 'ok' },
        'HK-0007': { hunter: 'ok', skeptic: 'object-guard' },
      };
      const row = table[id];
      assert.ok(row, id);
      if (turn === 'skeptic') return row.skeptic;
      return turn === 'follow-up' ? (row.followUp ?? 'ok') : row.hunter;
    };
    engine.guarded.add('HK-0006');
    engine.guarded.add('HK-0007');
    engine.certifies = (id) => id === 'HK-0007';
    const { result, budget } = await funnel(plan, { n: 7, engine, skeptic: true, concurrency: 2 });
    checkInvariants(result, engine, budget, 7, true);
    const summary = summarizeOutcomes(result.outcomes, true);
    assert.equal(summary.raised, 2, 'HK-0001, and HK-0003 whose objection is only a dispute');
    assert.equal(summary.unconfirmed, 3);
    assert.equal(summary.declined, 1);
    assert.equal(summary.guardedChop, 1);
    assert.deepEqual(summary.missingKinds, [
      ['source_controlled', 1],
      ['reaches_position', 1],
    ]);
    assert.equal(summary.objected, 1);
    assert.deepEqual(summary.notJudged, [['timeout', 1]]);
    assert.equal(failedCallCounts(result.outcomes), 'timeout 1');
    assert.equal(summary.disputed, 1);
    assert.equal(summary.refusedObjections, 1);
    const lines = renderJudgeSummary(summary);
    assert.equal(lines[0], 'BYOK judge: 7 candidate(s)');
    assert.ok(lines.includes('  raised to Validated  2'), lines.join('\n'));
    assert.ok(
      lines.includes(
        '  still candidates     3 judged, not raised, listed as candidates (declined 1; checks on the chop 1; ' +
          'atoms left out: source_controlled 1, reaches_position 1)',
      ),
      lines.join('\n'),
    );
    assert.ok(lines.some((l) => l.startsWith('  objected to          1 Unresolved by an objection the engine certified, not listed by default')));
    assert.ok(lines.includes('  not judged           1 (timeout 1), listed as candidates'), lines.join('\n'));
    assert.ok(lines.some((l) => l.startsWith('  skeptic              1 dispute(s) the engine could not certify: still listed')), lines.join('\n'));
    assert.ok(lines.includes('  skeptic              1 objection(s) refused: they cited no node of the evidence path'));
    assert.ok(!lines.join('\n').match(/precision|recall|%/));
    assert.deepEqual(candidateLines(result.outcomes), [
      'HK-0002 judged, not raised (atoms left out: source_controlled, reaches_position)',
      'HK-0004 judged, not raised (the model declined)',
      'HK-0005 not judged (timeout)',
      `HK-0006 judged, not raised (${GUARDED_CHOP_REASON})`,
      "HK-0007 not listed by default: the engine certified the skeptic's guard objection",
    ]);
  });

  it('names at most 50 candidates, then counts the rest', async () => {
    const { result } = await funnel(() => 'decline', { n: 53 });
    const lines = candidateLines(result.outcomes);
    assert.equal(lines.length, 51);
    assert.equal(lines[49], 'HK-0050 judged, not raised (the model declined)');
    assert.equal(lines[50], 'and 3 more not raised (see the report)');
  });

  it('names the refused atom kinds of unconfirmed candidates', async () => {
    const engine = new FakeEngine();
    engine.failKinds.add('reaches_position');
    const { result } = await funnel(() => 'ok', { n: 2, engine });
    const summary = summarizeOutcomes(result.outcomes, false);
    assert.deepEqual(summary.refusedKinds, [['reaches_position', 2]]);
    const lines = renderJudgeSummary(summary);
    assert.ok(lines.some((l) => l.includes('refused atoms: reaches_position 2')), lines.join('\n'));
    assert.ok(!lines.some((l) => l.includes('objected to')), 'no objection line without the skeptic');
  });
});
