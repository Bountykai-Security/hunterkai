/**
 * Pacing of BYOK calls: the call limiter, retries and their pauses, the provider breaker, and the
 * skeptic's call sent alongside the hunter's. Fake providers and a fake sleep only: no network,
 * no real waiting.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { Budget } from '../src/byok/budget.js';
import { BREAKER_DETAIL, STOPPED_DETAIL, runFunnel, type FunnelOptions, type FunnelResult } from '../src/byok/funnel.js';
import {
  BREAKER_PROBE_DELAY_MS,
  CallLimiter,
  LIMITER_GROWTH_AFTER,
  ProviderBreaker,
  StopRule,
  reportOf,
  type ProviderStop,
} from '../src/byok/pacing.js';
import type { ModelPrice } from '../src/byok/prices.js';
import { ProviderError, failureForStatus, type ProviderOutcome, type ProviderRequest } from '../src/byok/provider.js';
import { FakeEngine, FakeProvider, turnOf, type Fault } from './support/fake-provider.js';

const PRICE: ModelPrice = {
  key: 'anthropic/claude-opus-5-5',
  date: '2026-11-03',
  entry: { input: 4, output: 20, cache_read: 0.2, cache_write: 5 },
};

function ids(n: number): string[] {
  return Array.from({ length: n }, (_v, i) => `HK-${String(i + 1).padStart(4, '0')}`);
}

/** Let every ready promise and timer callback run. */
async function settle(rounds = 20): Promise<void> {
  for (let i = 0; i < rounds; i++) await new Promise((resolve) => setImmediate(resolve));
}

/** A funnel run with a fake sleep that records each pause, and the events it said. */
async function paced(
  provider: FakeProvider,
  run: { n: number; concurrency?: number; skeptic?: boolean; engine?: FakeEngine; options?: Partial<FunnelOptions> },
): Promise<{ result: FunnelResult; engine: FakeEngine; sleeps: number[]; events: string[] }> {
  const engine = run.engine ?? new FakeEngine();
  const sleeps: number[] = [];
  const events: string[] = [];
  const result = await runFunnel({
    scanId: 's-test-1',
    candidates: ids(run.n),
    engine,
    provider,
    price: PRICE,
    budget: new Budget(50_000_000),
    maxOutputTokens: 2000,
    timeoutMs: 1000,
    concurrency: run.concurrency ?? 1,
    skeptic: run.skeptic ?? false,
    sleep: async (ms) => {
      sleeps.push(ms);
    },
    now: () => 0,
    onEvent: (line) => events.push(line),
    ...run.options,
  });
  return { result, engine, sleeps, events };
}

/** A provider whose calls wait until the test answers them, one by one. */
class HeldProvider extends FakeProvider {
  readonly held: Array<{ request: ProviderRequest; answer: (fault: Fault) => void }> = [];
  inFlight = 0;

  constructor() {
    super(() => 'ok');
    const answerWith = new FakeProvider((_call, request) => this.faultFor(request));
    this.complete = (request: ProviderRequest): Promise<ProviderOutcome> => {
      this.calls.push(request);
      this.inFlight += 1;
      return new Promise<Fault>((resolve) => this.held.push({ request, answer: resolve })).then(async (fault) => {
        this.inFlight -= 1;
        this.planned.set(request, fault);
        return answerWith.complete(request);
      });
    };
  }

  private readonly planned = new Map<ProviderRequest, Fault>();

  private faultFor(request: ProviderRequest): Fault {
    return this.planned.get(request) ?? 'ok';
  }

  /** Answer the oldest held call. */
  answerNext(fault: Fault = 'ok'): ProviderRequest {
    const next = this.held.shift();
    assert.ok(next, 'a held call');
    next.answer(fault);
    return next.request;
  }
}

describe('BYOK call limiter', () => {
  it('halves on a rate limit or an overload, never below one, and grows back by one', () => {
    const limiter = new CallLimiter(8);
    assert.equal(limiter.limit, 8);
    assert.equal(limiter.throttled(), 4);
    assert.equal(limiter.throttled(), 2);
    assert.equal(limiter.throttled(), 1);
    assert.equal(limiter.throttled(), undefined, 'already at one');
    assert.equal(limiter.limit, 1);
    for (let i = 1; i < LIMITER_GROWTH_AFTER; i++) assert.equal(limiter.succeeded(), undefined);
    assert.equal(limiter.succeeded(), 2, `one more after ${LIMITER_GROWTH_AFTER} successes`);
    limiter.throttled();
    for (let i = 1; i < LIMITER_GROWTH_AFTER; i++) limiter.succeeded();
    assert.equal(limiter.limit, 1, 'a throttle starts the count again');
    for (let i = 0; i < 40; i++) limiter.succeeded();
    assert.equal(limiter.limit, 8, 'never above the run concurrency');
  });

  it('lets waiting calls through in order, and drops one whose run is cancelled', async () => {
    const limiter = new CallLimiter(1);
    const signal = new AbortController().signal;
    assert.equal(await limiter.acquire(signal), true);
    const order: string[] = [];
    const cancel = new AbortController();
    const second = limiter.acquire(signal).then((ok) => order.push(`second ${ok}`));
    const dropped = limiter.acquire(cancel.signal).then((ok) => order.push(`dropped ${ok}`));
    const third = limiter.acquire(signal).then((ok) => order.push(`third ${ok}`));
    cancel.abort();
    await dropped;
    limiter.release();
    await second;
    assert.deepEqual(order, ['dropped false', 'second true']);
    limiter.release();
    await third;
    assert.deepEqual(order, ['dropped false', 'second true', 'third true']);
  });
});

describe('BYOK provider breaker', () => {
  it('counts only network and server failures in a row', () => {
    assert.equal(reportOf('network'), 'failed');
    assert.equal(reportOf('server_error'), 'failed');
    assert.equal(reportOf('rate_limited'), 'answered');
    assert.equal(reportOf('overloaded'), 'answered');
    assert.equal(reportOf('timeout'), 'other');
    const breaker = new ProviderBreaker(async () => undefined, () => 0);
    assert.equal(breaker.report('failed', false), undefined);
    assert.equal(breaker.report('failed', false), undefined);
    assert.equal(breaker.report('answered', false), undefined, 'an answer starts the count again');
    assert.equal(breaker.report('failed', false), undefined);
    assert.equal(breaker.report('other', false), undefined, 'a timeout counts for nothing');
    assert.equal(breaker.report('failed', false), undefined);
    assert.equal(breaker.report('failed', false), 'opened');
  });

  it('sends one probe after the delay, and the others wait for its result', async () => {
    const sleeps: number[] = [];
    let clock = 1000;
    const breaker = new ProviderBreaker(
      async (ms) => {
        sleeps.push(ms);
      },
      () => clock,
    );
    for (let i = 0; i < 3; i++) breaker.report('failed', false);
    clock = 1000 + 5000;
    const signal = new AbortController().signal;
    const probe = await breaker.admit(signal);
    assert.equal(probe, 'probe');
    assert.deepEqual(sleeps, [BREAKER_PROBE_DELAY_MS - 5000], 'the probe waits out the rest of the delay');
    let waited: string | undefined;
    const other = breaker.admit(signal).then((a) => (waited = a));
    await settle();
    assert.equal(waited, undefined, 'a call waits while the probe is out');
    assert.equal(breaker.report('answered', true), 'resumed');
    await other;
    assert.equal(waited, 'send');
  });

  it('stops for the rest of the run when the probe fails', async () => {
    const breaker = new ProviderBreaker(async () => undefined, () => 0);
    for (let i = 0; i < 3; i++) breaker.report('failed', false);
    const signal = new AbortController().signal;
    assert.equal(await breaker.admit(signal), 'probe');
    const other = breaker.admit(signal);
    assert.equal(breaker.report('failed', true), 'stopped');
    assert.equal(await other, 'stopped');
    assert.equal(await breaker.admit(signal), 'stopped');
    assert.ok(breaker.stopped);
  });

  it('hands the probe to the next call when it was not sent', async () => {
    const breaker = new ProviderBreaker(async () => undefined, () => 0);
    for (let i = 0; i < 3; i++) breaker.report('failed', false);
    const signal = new AbortController().signal;
    assert.equal(await breaker.admit(signal), 'probe');
    const next = breaker.admit(signal);
    breaker.abandonProbe();
    assert.equal(await next, 'probe');
  });
});

describe('BYOK retries', () => {
  it('retries three times, 2, 4 and 8 s apart, when the provider names no pause', async () => {
    const provider = new FakeProvider(() => '529');
    const { result, sleeps } = await paced(provider, { n: 1 });
    assert.equal(provider.calls.length, 4);
    assert.deepEqual(sleeps, [2000, 4000, 8000]);
    assert.equal(result.receipt.retries, 3);
    const outcome = result.outcomes[0];
    assert.ok(outcome?.state === 'not_judged' && outcome.reason === 'provider_error');
  });

  it("honours the provider's Retry-After, up to 60 s", async () => {
    const provider = new FakeProvider(() => 'ok');
    const complete = provider.complete.bind(provider);
    let call = 0;
    provider.complete = async (request) => {
      call += 1;
      if (call === 1) throw new ProviderError('rate_limited', 'HTTP 429', { status: 429, retryAfterMs: 60_000 });
      return complete(request);
    };
    const { result, sleeps } = await paced(provider, { n: 1 });
    assert.deepEqual(sleeps, [60_000]);
    assert.equal(result.outcomes[0]?.state, 'judged');
  });

  it('never opens the breaker on rate limits', async () => {
    const provider = new FakeProvider(() => '429');
    const { events } = await paced(provider, { n: 3 });
    assert.equal(provider.calls.length, 12, 'every candidate gets its four calls');
    assert.ok(!events.some((e) => /probe/.test(e)), events.join('\n'));
  });
});

describe('BYOK breaker in a run', () => {
  it('stops sending after three failures and a failed probe; the rest are not judged, with one line', async () => {
    const provider = new FakeProvider(() => '500');
    const { result, sleeps, events, engine } = await paced(provider, { n: 5 });
    assert.equal(provider.calls.length, 4, 'three failures, then one probe');
    assert.deepEqual(sleeps, [2000, 4000, 8000, BREAKER_PROBE_DELAY_MS]);
    assert.equal(events.filter((e) => /no more calls are sent/.test(e)).length, 1, events.join('\n'));
    assert.equal(events.filter((e) => /one probe call in 30 s/.test(e)).length, 1, events.join('\n'));
    for (const outcome of result.outcomes) {
      assert.ok(outcome.state === 'not_judged' && outcome.reason === 'provider_error', outcome.id);
    }
    assert.deepEqual(
      result.outcomes.slice(1).map((o) => (o.state === 'not_judged' ? o.detail : undefined)),
      Array.from({ length: 4 }, () => BREAKER_DETAIL),
    );
    assert.equal(engine.of('hunter').length, 5, 'every candidate is still recorded with the engine');
    assert.equal(result.receipt.notJudged.provider_error, 5);
  });

  it('stops the skeptic too: every hunter and skeptic state is not judged', async () => {
    const provider = new FakeProvider(() => '500');
    const { result, engine } = await paced(provider, { n: 3, skeptic: true, concurrency: 2 });
    // Three failures open the breaker; a call already out when it opened may still fail; one probe.
    assert.ok(provider.calls.length >= 4 && provider.calls.length <= 5, `calls sent: ${provider.calls.length}`);
    for (const outcome of result.outcomes) {
      assert.ok(outcome.state === 'not_judged' && outcome.reason === 'provider_error', outcome.id);
      assert.ok(outcome.skeptic?.state === 'not_judged' && outcome.skeptic.reason === 'provider_error', outcome.id);
    }
    assert.equal(engine.of('skeptic').length, 3);
  });

  it('counts in the receipt only the retries that were sent', async () => {
    for (const concurrency of [1, 2, 4, 8]) {
      for (const skeptic of [false, true]) {
        const provider = new FakeProvider(() => '500');
        const { result } = await paced(provider, { n: concurrency, concurrency, skeptic });
        // A call's first attempt and its retries carry the same turn and candidate; the breaker
        // stops retries that were scheduled while the provider was down before they are sent.
        const calls = new Set(
          provider.calls.map((r) => `${turnOf(r)} ${/^candidate: (.+)$/m.exec(r.previous?.[0]?.content ?? r.user)?.[1] ?? ''}`),
        );
        const label = `concurrency ${concurrency}${skeptic ? ', with the skeptic' : ''}`;
        assert.equal(result.receipt.calls, provider.calls.length, label);
        assert.equal(result.receipt.failedCalls, provider.calls.length, label);
        assert.equal(result.receipt.retries, provider.calls.length - calls.size, label);
        assert.equal(result.receipt.byRole.hunter.retries + result.receipt.byRole.skeptic.retries, result.receipt.retries, label);
      }
    }
  });

  it('goes on when the provider answers the probe', async () => {
    const provider = new FakeProvider((call) => (call < 3 ? 'network' : 'ok'));
    const { result, events } = await paced(provider, { n: 4 });
    assert.ok(result.outcomes.every((o) => o.state === 'judged'));
    assert.ok(events.includes('the provider answered the probe call; judging goes on'), events.join('\n'));
    assert.equal(provider.calls.length, 4 + 3);
  });
});

describe('BYOK errors that every call would get', () => {
  const error = (status: number, message: string): ProviderError => new ProviderError(failureForStatus(status), message, { status });

  it('stops at a refused key, and at a 403 only while the provider has answered nothing', () => {
    assert.deepEqual(new StopRule().failed('HK-0001', error(401, 'no such key')), { cause: 'key_refused', message: 'no such key' });
    assert.deepEqual(new StopRule().failed('HK-0001', error(403, 'not allowed')), { cause: 'key_refused', message: 'not allowed' });
    const rule = new StopRule();
    rule.answered();
    assert.equal(rule.failed('HK-0002', error(403, 'the input was flagged')), undefined, 'the key works: this can be about the candidate');
    assert.deepEqual(rule.failed('HK-0003', error(403, 'the input was flagged')), { cause: 'same_error', message: 'the input was flagged' });
    assert.equal(rule.failed('HK-0004', error(401, 'no such key'))?.cause, 'key_refused', 'a key can be revoked while a run goes on');
  });

  it('stops at a client error that comes back, word for word, for another candidate', () => {
    const rule = new StopRule();
    assert.equal(rule.failed('HK-0001', error(400, 'no credit')), undefined);
    assert.equal(rule.failed('HK-0001', error(400, 'no credit')), undefined, 'the same candidate');
    assert.equal(rule.failed('HK-0002', error(400, 'too long')), undefined, 'another message');
    assert.equal(rule.failed('HK-0002', error(404, 'no credit')), undefined, 'another status');
    rule.answered();
    assert.equal(rule.failed('HK-0003', error(400, 'no credit')), undefined, 'a call was answered in between');
    for (const kind of ['timeout', 'network', 'cut_stream', 'invalid_response', 'server_error'] as const) {
      assert.equal(rule.failed('HK-0003', new ProviderError(kind, 'x')), undefined, kind);
      assert.equal(rule.failed('HK-0004', new ProviderError(kind, 'x')), undefined, kind);
    }
    assert.deepEqual(rule.failed('HK-0004', error(400, 'no credit')), { cause: 'same_error', message: 'no credit' });
  });

  it('stops when the provider asks to wait more than a minute', () => {
    const wait = (kind: 'rate_limited' | 'overloaded' | 'server_error', retryAfterMs: number): ProviderError =>
      new ProviderError(kind, 'the spending limit is reached', { status: 429, retryAfterMs });
    const rule = new StopRule();
    rule.answered();
    for (const kind of ['rate_limited', 'overloaded', 'server_error'] as const) {
      assert.equal(rule.failed('HK-0001', wait(kind, 60_000)), undefined);
      assert.deepEqual(rule.failed('HK-0001', wait(kind, 60_001)), {
        cause: 'long_wait',
        message: 'the spending limit is reached',
        retryAfterMs: 60_001,
      });
    }
  });

  it('stops when three candidates in a row end rate limited or overloaded', () => {
    const rule = new StopRule();
    assert.equal(rule.gaveUp('HK-0001', error(429, 'too many requests')), undefined);
    assert.equal(rule.gaveUp('HK-0001', error(429, 'too many requests')), undefined, 'the skeptic of the same candidate');
    assert.equal(rule.gaveUp('HK-0002', error(529, 'overloaded')), undefined);
    rule.answered();
    assert.equal(rule.gaveUp('HK-0003', error(529, 'overloaded')), undefined, 'a call was answered in between');
    assert.equal(rule.gaveUp('HK-0004', error(429, 'too many requests')), undefined);
    assert.equal(rule.gaveUp('HK-0005', error(500, 'internal error')), undefined, 'the breaker counts server errors');
    assert.deepEqual(rule.gaveUp('HK-0005', error(529, 'overloaded')), { cause: 'stays_busy', message: 'overloaded' });
  });

  it('ends the pause before a retry and the wait of a probe', async () => {
    // Pauses that only an end of the calls ends: with any of them left, the run would never finish.
    const untilEnded = (_ms: number, signal: AbortSignal): Promise<void> =>
      new Promise((resolve) => (signal.aborted ? resolve() : signal.addEventListener('abort', () => resolve(), { once: true })));
    const provider = new FakeProvider((call) => (call === 0 ? '529' : 'ok'));
    const complete = provider.complete.bind(provider);
    provider.complete = async (request) => {
      if (provider.calls.length === 0) return complete(request);
      provider.calls.push(request);
      await settle();
      throw error(401, 'no such key');
    };
    const stops: ProviderStop[] = [];
    const { result, events } = await paced(provider, { n: 5, concurrency: 2, options: { sleep: untilEnded, onStopped: (stop) => stops.push(stop) } });
    assert.equal(provider.calls.length, 2, 'no retry is sent');
    assert.deepEqual(stops, [{ cause: 'key_refused', message: 'no such key' }]);
    assert.ok(!events.some((e) => e.includes('no such key')), events.join('\n'));
    assert.deepEqual(
      result.outcomes.map((o) => (o.state === 'not_judged' ? o.detail : o.state)),
      [STOPPED_DETAIL, 'auth_error', STOPPED_DETAIL, STOPPED_DETAIL, STOPPED_DETAIL],
    );

    const breaker = new ProviderBreaker(untilEnded, () => 0);
    for (let i = 0; i < 3; i++) breaker.report('failed', false);
    const signal = new AbortController().signal;
    const probe = breaker.admit(signal);
    const other = breaker.admit(signal);
    breaker.stop();
    assert.deepEqual(await Promise.all([probe, other]), ['stopped', 'stopped']);
  });

  it('sends no call that waited for room in the budget, and books nothing for it', async () => {
    const provider = new FakeProvider(() => 'ok');
    provider.complete = async (request) => {
      provider.calls.push(request);
      await settle();
      throw error(401, 'no such key');
    };
    // The worst case of a call here is about $0.08: two do not fit at once.
    const budget = new Budget(100_000);
    const { result } = await paced(provider, { n: 3, concurrency: 3, options: { budget } });
    assert.equal(provider.calls.length, 1);
    assert.equal(budget.spentMicros, 0);
    assert.equal(budget.reservedMicros, 0);
    assert.equal(result.receipt.notJudged.provider_error, 3);
  });
});

describe('BYOK calls in flight', () => {
  it('halves the calls in flight after a rate limit, then lets them grow back', async () => {
    const provider = new HeldProvider();
    const events: string[] = [];
    const run = runFunnel({
      scanId: 's-test-1',
      candidates: ids(8),
      engine: new FakeEngine(),
      provider,
      price: PRICE,
      budget: new Budget(50_000_000),
      maxOutputTokens: 2000,
      timeoutMs: 60_000,
      concurrency: 4,
      sleep: async () => undefined,
      onEvent: (line) => events.push(line),
    });
    await settle();
    assert.equal(provider.inFlight, 4, 'the run concurrency at first');
    provider.answerNext('429');
    await settle();
    assert.ok(events.includes('HK-0001: the provider is busy; at most 2 calls in flight now'), events.join('\n'));
    assert.equal(provider.inFlight, 3, 'no new call while three are out and the limit is two');
    provider.answerNext('ok');
    await settle();
    assert.equal(provider.inFlight, 2);
    provider.answerNext('ok');
    await settle();
    assert.equal(provider.inFlight, 2, 'a freed slot goes to the next call, within the limit');
    let most = 0;
    while (provider.held.length > 0) {
      most = Math.max(most, provider.inFlight);
      provider.answerNext('ok');
      await settle();
    }
    const result = await run;
    assert.ok(result.outcomes.every((o) => o.state === 'judged'));
    assert.ok(most > 2, `the limit grew back after successes (most in flight ${most})`);
    assert.ok(most <= 4);
  });

  it("sends the skeptic's call alongside the hunter's, and records the hunter's answer first", async () => {
    const provider = new HeldProvider();
    const engine = new FakeEngine();
    const run = runFunnel({
      scanId: 's-test-1',
      candidates: ids(1),
      engine,
      provider,
      price: PRICE,
      budget: new Budget(50_000_000),
      maxOutputTokens: 2000,
      timeoutMs: 60_000,
      concurrency: 2,
      skeptic: true,
      sleep: async () => undefined,
    });
    await settle();
    assert.deepEqual(
      provider.held.map((h) => turnOf(h.request)),
      ['hunter', 'skeptic'],
      'both calls of the candidate are out at once',
    );
    // The skeptic answers first; the engine still records the hunter's answer first.
    const skeptic = provider.held.findIndex((h) => turnOf(h.request) === 'skeptic');
    const [held] = provider.held.splice(skeptic, 1);
    held?.answer('ok');
    await settle();
    assert.equal(engine.submissions.length, 0, 'nothing is recorded before the hunter answers');
    provider.answerNext('ok');
    const result = await run;
    assert.deepEqual(
      engine.submissions.map((s) => s.judge.role),
      ['hunter', 'skeptic'],
    );
    assert.equal(result.outcomes[0]?.tier, 'validated');
    assert.equal(result.outcomes[0]?.skeptic?.state, 'no_objection');
  });

  it('keeps each outcome at its candidate, whatever order the calls finish in', async () => {
    const provider = new HeldProvider();
    const run = runFunnel({
      scanId: 's-test-1',
      candidates: ids(6),
      engine: new FakeEngine(),
      provider,
      price: PRICE,
      budget: new Budget(50_000_000),
      maxOutputTokens: 2000,
      timeoutMs: 60_000,
      concurrency: 6,
      sleep: async () => undefined,
    });
    await settle();
    while (provider.held.length > 0) {
      const last = provider.held.pop();
      last?.answer(provider.held.length % 2 === 0 ? 'ok' : 'decline');
      await settle();
    }
    const result = await run;
    assert.deepEqual(
      result.outcomes.map((o) => o.id),
      ids(6),
    );
  });
});
