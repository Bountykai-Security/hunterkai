/**
 * Pacing of a BYOK run's model calls: a limiter of the calls in flight that backs off when the
 * provider says it is rate limited or overloaded, a breaker that stops sending once the provider
 * keeps failing, and a rule that finds the errors every later call would get too.
 *
 * All are in-process bookkeeping only: they decide when the funnel sends a call, never what it
 * sends, and they make no call of their own.
 *
 * @module
 */

import type { ProviderError, ProviderFailure } from './provider.js';

/** Successful calls in a row after which the limiter allows one more call in flight. */
export const LIMITER_GROWTH_AFTER = 4;

/**
 * Caps the calls in flight. It starts at the run's concurrency; a rate limit or an overload
 * halves it (never below 1), and every [`LIMITER_GROWTH_AFTER`] successful calls in a row raise
 * it by one, up to the run's concurrency. Waiting calls are let through in the order they asked.
 */
export class CallLimiter {
  private current: number;
  private inFlight = 0;
  private successes = 0;
  private readonly waiting: Array<() => void> = [];

  /** `max`: the run's concurrency (at least 1). */
  constructor(private readonly max: number) {
    this.max = Math.max(1, Math.floor(max));
    this.current = this.max;
  }

  /** Calls allowed in flight now. */
  get limit(): number {
    return this.current;
  }

  /**
   * Wait for a slot. Resolves true with the slot taken, or false when `signal` aborts first (no
   * slot taken). Every true must be paired with one [`release`](CallLimiter.release).
   */
  acquire(signal: AbortSignal): Promise<boolean> {
    if (signal.aborted) return Promise.resolve(false);
    if (this.inFlight < this.current && this.waiting.length === 0) {
      this.inFlight += 1;
      return Promise.resolve(true);
    }
    return new Promise((resolve) => {
      const onAbort = (): void => {
        const index = this.waiting.indexOf(admit);
        if (index >= 0) this.waiting.splice(index, 1);
        resolve(false);
      };
      const admit = (): void => {
        signal.removeEventListener('abort', onAbort);
        this.inFlight += 1;
        resolve(true);
      };
      this.waiting.push(admit);
      signal.addEventListener('abort', onAbort, { once: true });
    });
  }

  /** Give a slot back. */
  release(): void {
    this.inFlight = Math.max(0, this.inFlight - 1);
    this.wake();
  }

  /** The provider answered a call. Returns the new limit when it grew. */
  succeeded(): number | undefined {
    this.successes += 1;
    if (this.successes < LIMITER_GROWTH_AFTER || this.current >= this.max) return undefined;
    this.successes = 0;
    this.current += 1;
    this.wake();
    return this.current;
  }

  /** The provider said it is rate limited or overloaded. Returns the new limit when it fell. */
  throttled(): number | undefined {
    this.successes = 0;
    const lowered = Math.max(1, Math.floor(this.current / 2));
    if (lowered === this.current) return undefined;
    this.current = lowered;
    return lowered;
  }

  private wake(): void {
    while (this.inFlight < this.current && this.waiting.length > 0) {
      const next = this.waiting.shift();
      next?.();
    }
  }
}

/** Failures in a row, of the kinds the breaker counts, after which it opens. */
export const BREAKER_THRESHOLD = 3;
/** How long an open breaker waits before its one probe call. */
export const BREAKER_PROBE_DELAY_MS = 30_000;

/** Failures that say the provider cannot be reached or is failing: they count toward the breaker. */
const BREAKER_FAILURES: ReadonlySet<ProviderFailure> = new Set(['network', 'server_error']);

/** What happened to one sent call, as the breaker sees it. */
export type CallReport =
  /** The provider answered: text, a refusal, or an error status that is not a server failure. */
  | 'answered'
  /** A network or server failure. */
  | 'failed'
  /** Neither (a timeout, a cut stream, a cancel, an unexpected error): counts for nothing. */
  | 'other';

/** The report of a provider failure kind. */
export function reportOf(kind: ProviderFailure): CallReport {
  if (BREAKER_FAILURES.has(kind)) return 'failed';
  if (kind === 'rate_limited' || kind === 'overloaded' || kind === 'client_error' || kind === 'auth_error') return 'answered';
  return 'other';
}

/** What a call may do, as the breaker decides. */
export type Admission = 'send' | 'probe' | 'stopped';

/** How the breaker's state changed after a report. */
export type BreakerChange = 'opened' | 'resumed' | 'stopped' | undefined;

/**
 * Stops sending calls to a provider that keeps failing. After [`BREAKER_THRESHOLD`] network or
 * server failures in a row it opens: calls wait, and one probe call is sent
 * [`BREAKER_PROBE_DELAY_MS`] later. If the provider answers the probe, calls go on as before;
 * otherwise the breaker stops for the rest of the run, and every later call is refused without
 * being sent (the funnel records its candidate as not judged, `provider_error`). The funnel stops
 * it too ([`stop`](ProviderBreaker.stop)) when the [`StopRule`] says so.
 */
export class ProviderBreaker {
  private state: 'closed' | 'open' | 'probing' | 'stopped' = 'closed';
  private readonly end = new AbortController();
  private failures = 0;
  private openedAt = 0;
  private settled: Promise<void> = Promise.resolve();
  private settle: () => void = () => undefined;

  constructor(
    private readonly sleep: (ms: number, signal: AbortSignal) => Promise<void>,
    private readonly now: () => number,
    private readonly threshold = BREAKER_THRESHOLD,
    private readonly probeDelayMs = BREAKER_PROBE_DELAY_MS,
  ) {}

  /** True once the breaker stopped for the rest of the run. */
  get stopped(): boolean {
    return this.state === 'stopped';
  }

  /** Aborts when the breaker stops for the rest of the run: a pause before a call is then over. */
  get ended(): AbortSignal {
    return this.end.signal;
  }

  /** Stop for the rest of the run, in whatever state: no call that waits or comes later is sent. */
  stop(): void {
    this.state = 'stopped';
    this.end.abort();
    this.release();
  }

  /**
   * Wait until a call may be sent: `send` when the breaker is closed, `probe` for the one call
   * sent after an open breaker's delay (report its result), `stopped` when nothing more may be
   * sent. Returns at once with the state it is in when `signal` aborts.
   */
  async admit(signal: AbortSignal): Promise<Admission> {
    for (;;) {
      if (this.state === 'closed') return 'send';
      if (this.state === 'stopped') return 'stopped';
      if (signal.aborted) return 'send';
      if (this.state === 'open') {
        this.state = 'probing';
        const wait = this.openedAt + this.probeDelayMs - this.now();
        if (wait > 0) await this.sleep(wait, AbortSignal.any([signal, this.ended]));
        return this.stopped ? 'stopped' : 'probe';
      }
      // Another call is the probe: wait for its result.
      await this.settled;
    }
  }

  /** Report the result of a call that was sent (or the probe that could not be sent). */
  report(result: CallReport, probe: boolean): BreakerChange {
    if (probe && this.state === 'probing') {
      if (result === 'answered') {
        this.state = 'closed';
        this.failures = 0;
        this.release();
        return 'resumed';
      }
      this.stop();
      return 'stopped';
    }
    if (result === 'answered') {
      this.failures = 0;
      return undefined;
    }
    if (result === 'other' || this.state !== 'closed') return undefined;
    this.failures += 1;
    if (this.failures < this.threshold) return undefined;
    this.state = 'open';
    this.openedAt = this.now();
    this.pend();
    return 'opened';
  }

  /**
   * The probe was not sent, or was cancelled (no budget for it, or the run is ending): the next
   * call that asks becomes the probe, at once.
   */
  abandonProbe(): void {
    if (this.state !== 'probing') return;
    this.state = 'open';
    this.openedAt = Math.min(this.openedAt, this.now() - this.probeDelayMs);
    const settle = this.settle;
    this.pend();
    settle();
  }

  /** A fresh result for calls to wait on. */
  private pend(): void {
    this.settled = new Promise((resolve) => {
      this.settle = resolve;
    });
  }

  private release(): void {
    this.settle();
    this.settled = Promise.resolve();
  }
}

/** The longest wait a provider may ask for (Retry-After) before the calls of the run end instead. */
export const MAX_RETRY_AFTER_MS = 60_000;
/** Candidates in a row whose calls end rate limited or overloaded, after which the calls of the run end. */
export const BUSY_CANDIDATES = 3;

/** Why errors of a provider that can be reached end the calls of a run. */
export type StopCause =
  /** It refused the key. */
  | 'key_refused'
  /** It gave the calls about two candidates the same client error: no credit, an unknown model. */
  | 'same_error'
  /** It asked for a wait longer than [`MAX_RETRY_AFTER_MS`]: a spending limit, for example. */
  | 'long_wait'
  /** It stayed rate limited or overloaded for [`BUSY_CANDIDATES`] candidates in a row. */
  | 'stays_busy';

/** The error that ended the calls of a run. */
export interface ProviderStop {
  cause: StopCause;
  /** The provider's error in [`ProviderError`]'s words: redacted and cut short, not escaped. */
  message: string;
  /** The wait the provider asked for (`long_wait`). */
  retryAfterMs?: number;
}

/**
 * Finds the errors that every later call of the run would get too, so that they cost one or two
 * calls and not one for each candidate:
 *
 * - the provider refused the key: HTTP 401, or 403 while it has not answered any call. Once it has,
 *   the key works, and a 403 can be about one candidate, so it counts as a client error;
 * - a client error with the status and the message that a call about another candidate got, with no
 *   call answered in between. One such error can be about its candidate alone, and so can the same
 *   error for the hunter's and the skeptic's call about it;
 * - a wait the provider asks for that is longer than [`MAX_RETRY_AFTER_MS`];
 * - calls that still end rate limited or overloaded after their retries, for [`BUSY_CANDIDATES`]
 *   candidates with no call answered in between.
 */
export class StopRule {
  private answeredOnce = false;
  /** The client errors since the last answer, each with the candidate that got it first. */
  private readonly errors = new Map<string, string>();
  /** The candidates since the last answer whose calls ended rate limited or overloaded. */
  private readonly busy = new Set<string>();

  /** The provider answered a call, with text or a refusal. */
  answered(): void {
    this.answeredOnce = true;
    this.errors.clear();
    this.busy.clear();
  }

  /** The last retry of a call about `candidate` failed. Returns why no more calls should be sent, if so. */
  gaveUp(candidate: string, error: ProviderError): ProviderStop | undefined {
    if (error.kind !== 'rate_limited' && error.kind !== 'overloaded') return undefined;
    this.busy.add(candidate);
    return this.busy.size < BUSY_CANDIDATES ? undefined : { cause: 'stays_busy', message: error.message };
  }

  /** A call about `candidate` failed with `error`. Returns why no more calls should be sent, if so. */
  failed(candidate: string, error: ProviderError): ProviderStop | undefined {
    const { kind, status, message, retryAfterMs } = error;
    if (error.retryable && retryAfterMs !== undefined && retryAfterMs > MAX_RETRY_AFTER_MS) {
      return { cause: 'long_wait', message, retryAfterMs };
    }
    if (kind === 'auth_error' && (status === 401 || !this.answeredOnce)) return { cause: 'key_refused', message };
    if (kind !== 'auth_error' && kind !== 'client_error') return undefined;
    const key = `${status} ${message}`;
    const first = this.errors.get(key);
    if (first === undefined) this.errors.set(key, candidate);
    return first === undefined || first === candidate ? undefined : { cause: 'same_error', message };
  }
}
