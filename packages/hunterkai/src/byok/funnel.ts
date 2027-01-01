/**
 * The BYOK funnel: judge the engine's eligible candidates with the user's own model, under a
 * dollar budget.
 *
 * For each candidate, in the order given:
 *
 * 1. **Hunter.** Fetch the redacted slice, price the call's worst case and reserve it, send it,
 *    settle the reservation and check the answer. When a parsed answer leaves out load-bearing
 *    atoms (and does not decline), ask again once in the same conversation, naming the missing
 *    atoms with their exact shapes; that follow-up turn is reserved, priced and counted like any
 *    call. Submit the claim atoms (or the reason it was not judged) to the engine, which alone
 *    decides the tier: a candidate whose claims do not all verify stays a candidate.
 * 2. **Skeptic** (when on). One call with the skeptic prompt, sent alongside the hunter's (it needs
 *    only the slice) and submitted after the hunter's answer. It may object by citing one node
 *    of the slice and its mechanism, or say it has no objection. The engine certifies an objection
 *    only from its own facts (the finding becomes Unresolved); any other objection at a node of
 *    the evidence path is a dispute (the finding keeps the hunter's outcome and stays listed), and
 *    one anywhere else is refused and recorded.
 *
 * Both roles share the budget and the calls in flight. A [`CallLimiter`] halves the calls in flight
 * when the provider is rate limited or overloaded and lets them grow back as calls succeed; a
 * call is retried up to three times (2, 4 and 8 s apart, or after the provider's Retry-After, at
 * most 60 s), and one whose retry the budget has no room for ends as the provider's error, not as
 * `budget`; a [`ProviderBreaker`] stops sending after repeated network or server failures and
 * one failed probe, or when a [`StopRule`] finds an error that every later call would get too (a
 * refused key, no credit, a spending limit, a provider that stays rate limited). Calls in flight
 * then still finish and their answers are used; every
 * other call ends not judged, `provider_error`, unsent. Every
 * candidate's outcome is kept at its own index, whatever order its calls finish in.
 *
 * Every candidate ends in exactly one hunter
 * state: judged, or not judged with one reason; with the skeptic on, it also gets exactly one
 * skeptic state. These [`CandidateOutcome`]s are the only source of every count the run reports:
 * the receipt, the summary and the per-candidate lines. An answer the engine refuses as malformed (`invalid_params`: it records nothing
 * of it) is recorded instead as not judged, `invalid_output`, and the run goes on; any other
 * engine failure ends the run. An answer that is not exactly one JSON object of the right shape, or
 * that the provider cut, is not judged, `invalid_output`, with the reason as its detail. The text of
 * every answer not used goes to `onRejected` only, never to an event.
 *
 * @module
 */

import { EngineRpcError } from '../engine/errors.js';
import {
  RPC_ERROR_CODES,
  type BlockingCause,
  type CallUsage,
  type ClaimAtom,
  type ClaimAtomKind,
  type GuardedChop,
  type Judge,
  type NotJudgedReason,
  type SliceResult,
  type SubmitClaimsParams,
  type SubmitClaimsResult,
  type Tier,
} from '../types.js';
import { Budget, type Reservation } from './budget.js';
import { ReceiptBuilder, type CostReceipt, type JudgeRoleName } from './receipt.js';
import { usageCost, worstCaseCost, type Cost, type ModelPrice } from './prices.js';
import {
  PROMPT_VERSION,
  SKEPTIC_PROMPT_VERSION,
  SKEPTIC_SYSTEM_PROMPT,
  SYSTEM_PROMPT,
  buildFollowUp,
  buildSkepticPrompt,
  buildUserPrompt,
  missingLoadBearing,
  parseAnswer,
  parseSkepticAnswer,
  type LoadBearingKind,
} from './prompt.js';
import {
  BREAKER_PROBE_DELAY_MS,
  BREAKER_THRESHOLD,
  CallLimiter,
  ProviderBreaker,
  StopRule,
  reportOf,
  type CallReport,
  type ProviderStop,
} from './pacing.js';
import { ProviderError, type Provider, type ProviderTurn, type ProviderUsage } from './provider.js';
import type { RejectedAnswer } from './rejected.js';

/** Characters of slice text requested from the engine. */
export const SLICE_MAX_CHARS = 24_000;
/** Tokens added to the byte count of a prompt for message framing, and per earlier turn. */
const FRAMING_TOKENS = 256;
/** Default safety margin on worst-case reservations. */
export const DEFAULT_MARGIN = 1.1;
/** Retries of one call after a rate limit, an overload, a server or a network error. */
export const DEFAULT_MAX_RETRIES = 3;
/** Pause before the first retry when the provider names none; it doubles for each next retry. */
const FIRST_BACKOFF_MS = 2000;
/** Longest pause HunterKai chooses before a retry (a provider's Retry-After may ask for more). */
const MAX_BACKOFF_MS = 30_000;
/** Detail of a call the breaker kept from being sent. */
export const BREAKER_DETAIL = 'not sent: the provider kept failing';
/** Detail of a call that was not sent because an earlier error ended the calls of the run. */
export const STOPPED_DETAIL = 'not sent: the provider would refuse this call too';
const BREAKER_THRESHOLD_TEXT = `${BREAKER_THRESHOLD} times`;
const PROBE_DELAY_TEXT = `${BREAKER_PROBE_DELAY_MS / 1000} s`;

/** What the funnel needs from the engine. */
export interface FunnelEngine {
  slice(params: { scan_id: string; id: string; max_chars?: number }): Promise<SliceResult>;
  submitClaims(params: SubmitClaimsParams): Promise<SubmitClaimsResult>;
}

/** Settings of one funnel run. */
export interface FunnelOptions {
  scanId: string;
  /** Finding ids to judge, in this order. */
  candidates: readonly string[];
  engine: FunnelEngine;
  provider: Provider;
  price: ModelPrice;
  budget: Budget;
  maxOutputTokens: number;
  /** Client timeout per call. */
  timeoutMs: number;
  /** Calls in flight at once, both roles together. */
  concurrency: number;
  /**
   * Run the skeptic after each candidate's hunter (default off; `hunterkai scan --byok` turns it on
   * with `--skeptic` or `byok.skeptic` true, unless `--no-skeptic` is given).
   */
  skeptic?: boolean;
  /** Retries after a rate limit, an overload, a server or a network error (default 3). */
  maxRetries?: number;
  margin?: number;
  /** Cancels the run: calls in flight are aborted, remaining candidates end `cancelled`. */
  signal?: AbortSignal;
  /** Pause before a retry or a breaker probe (tests replace it). */
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
  /** Monotonic milliseconds (tests replace it). */
  now?: () => number;
  /** Called with one short line per notable event (retries, follow-ups, refusals, objections). */
  onEvent?: (line: string) => void;
  /**
   * Called at most once, with the error that ended the calls of the run because every later call
   * would get it too. No event repeats that error.
   */
  onStopped?: (stop: ProviderStop) => void;
  /**
   * Called with every answer that was not used, text included, for the rejected-answer store
   * (`rejected.ts`). Its text is never part of an event.
   */
  onRejected?: (answer: RejectedAnswer) => void;
}

/** Whether the hunter was asked again for load-bearing atoms its answer left out. */
export type FollowUp = 'none' | 'answered' | 'not_answered';

/** Where a cited node is, when the engine located it (repository data). */
export interface CitedPlace {
  path: string;
  line: number;
}

/** What the skeptic did for one candidate. */
export type SkepticOutcome =
  /** The engine certified the objection from its own facts: the finding is Unresolved. */
  | { state: 'certified'; node: number; mechanism: string; reason: string; location?: CitedPlace }
  /**
   * The objection cites a node of the finding's slice, but the engine could not certify it: a
   * dispute. The finding keeps the hunter's outcome and stays listed.
   */
  | { state: 'disputed'; node: number; mechanism: string; reason: string; location?: CitedPlace }
  /** The engine refused the objection (it cited no node of the finding's slice). */
  | { state: 'refused'; node: number; mechanism: string; reason: string }
  | { state: 'no_objection' }
  | { state: 'not_judged'; reason: NotJudgedReason; detail?: string };

/**
 * The final state of one candidate. `tier` and `blockingCause` are what the engine recorded after
 * the last submission (the skeptic's when it ran); they are absent only when the engine failed.
 */
export type CandidateOutcome =
  | {
      id: string;
      state: 'judged';
      tier: Tier;
      blockingCause?: BlockingCause;
      /** The hunter declined. */
      declined: boolean;
      /** Load-bearing atoms the submitted answer left out. */
      missing: LoadBearingKind[];
      /** Kinds of the submitted atoms the engine did not verify (judgement-only atoms aside). */
      refused: ClaimAtomKind[];
      /** Set when the checks on the chop alone kept the hunter's complete claim from a raise. */
      guardedChop?: GuardedChop;
      followUp: FollowUp;
      /** Why the follow-up turn got no answer, when the model was asked again and gave none. */
      followUpFailure?: NotJudgedReason;
      skeptic?: SkepticOutcome;
    }
  | {
      id: string;
      state: 'not_judged';
      reason: NotJudgedReason;
      detail?: string;
      tier?: Tier;
      blockingCause?: BlockingCause;
      skeptic?: SkepticOutcome;
    };

/** The result of a run. */
export interface FunnelResult {
  outcomes: CandidateOutcome[];
  receipt: CostReceipt;
  /**
   * Set when the budget had no room for any hunter call: the smallest worst case among them, in
   * micro-dollars. A smaller budget judges nothing.
   */
  smallestCallMicros?: number;
  /** Set when the engine failed during the run; later candidates could not be recorded. */
  engineError?: Error;
}

/** Atoms that never verify and whose failure blocks nothing (`claims::judgement_only`). */
const JUDGEMENT_ONLY: ReadonlySet<string> = new Set(['decline', 'judgement_note', 'path_feasible']);

const ENGINE_FAILED = 'the engine failed before this could be recorded';

function defaultSleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) return resolve();
    const timer = setTimeout(done, ms);
    function done(): void {
      clearTimeout(timer);
      signal.removeEventListener('abort', done);
      resolve();
    }
    signal.addEventListener('abort', done, { once: true });
  });
}

/**
 * Upper bound of the input tokens of a prompt: no tokenizer emits more tokens than bytes. Earlier
 * turns of the conversation count in full, with framing for each.
 */
export function inputTokensUpperBound(system: string, user: string, previous: readonly ProviderTurn[] = []): number {
  let bytes = Buffer.byteLength(system, 'utf8') + Buffer.byteLength(user, 'utf8') + FRAMING_TOKENS;
  for (const turn of previous) bytes += Buffer.byteLength(turn.content, 'utf8') + FRAMING_TOKENS;
  return bytes;
}

/** The usage of every call one role made for one candidate, summed for its submission. */
class Spend {
  private sent = 0;
  private readonly tokens = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };
  private micros = 0;
  private upperBound = false;

  /** Add a call that may have been billed (its cost is booked, or usage came back). */
  add(usage: ProviderUsage | null, cost: Cost): void {
    if (!usage && cost.micros === 0) return;
    this.sent += 1;
    this.tokens.input += usage?.inputTokens ?? 0;
    this.tokens.output += usage?.outputTokens ?? 0;
    this.tokens.cacheRead += usage?.cacheReadTokens ?? 0;
    this.tokens.cacheWrite += usage?.cacheWriteTokens ?? 0;
    this.micros += cost.micros;
    this.upperBound ||= cost.upperBound;
  }

  /** The submission's `usage`, or `undefined` when nothing was billed. */
  usage(priceDate: string): CallUsage | undefined {
    if (this.sent === 0) return undefined;
    return {
      input_tokens: this.tokens.input,
      output_tokens: this.tokens.output,
      cache_read_tokens: this.tokens.cacheRead,
      cache_write_tokens: this.tokens.cacheWrite,
      cost_usd: this.micros / 1_000_000,
      cost_is_upper_bound: this.upperBound,
      price_table_date: priceDate,
    };
  }
}

/** What one model call gave. */
type CallResult =
  | { kind: 'text'; text: string; stopReason: string | null }
  | { kind: 'refused'; category?: string }
  | { kind: 'failed'; reason: NotJudgedReason; detail?: string };

/** One role's answer for one candidate, ready to submit. */
type RoleAnswer =
  | { atoms: ClaimAtom[]; usage?: CallUsage }
  | { notJudged: NotJudgedReason; detail?: string; usage?: CallUsage };

/** A hunter's answer, with whether it was asked again. */
type HunterAnswer = RoleAnswer & { followUp?: FollowUp; followUpFailure?: NotJudgedReason };

/** What one submission recorded: the answer the engine took, and its verdict (none when it failed). */
interface Submitted {
  answer: HunterAnswer;
  verdict?: SubmitClaimsResult;
}

/** Most characters of an engine refusal kept in a not-judged detail. */
const MAX_REFUSAL_CHARS = 200;

/**
 * What went wrong with an answer, by its stop reason: the provider cut it, or reports that it does
 * not keep to its schema. Only the stop reasons named here say so. Providers end an answer normally
 * under many names (`end_turn`, `stop`), so any other one is no fault.
 */
function stopFault(stopReason: string | null, maxOutputTokens: number): string | undefined {
  switch (stopReason) {
    case 'max_tokens':
    case 'length':
      return `cut at the output limit; byok.max_output_tokens is ${maxOutputTokens}`;
    case 'model_context_window_exceeded':
      return 'cut because the context window of the model is full';
    case 'schema_enforcement_failed':
      return 'the provider reports that the answer does not keep to its schema (schema_enforcement_failed)';
    default:
      return undefined;
  }
}

/**
 * Read an answer with `parse`, or say why it cannot be used. One with a [`stopFault`] is not read,
 * even when what arrived holds a complete object: the part that was cut off can correct it.
 */
function readAnswer<T>(
  answer: { text: string; stopReason: string | null },
  maxOutputTokens: number,
  parse: (text: string) => T,
): T | { ok: false; reason: string } {
  const fault = stopFault(answer.stopReason, maxOutputTokens) ?? (answer.text.trim() === '' ? 'the answer is empty' : undefined);
  return fault === undefined ? parse(answer.text) : { ok: false, reason: fault };
}

/** True when the engine refused a request's params: it recorded nothing, and the session is fine. */
function refusedParams(error: unknown): error is EngineRpcError {
  return error instanceof EngineRpcError && error.code === RPC_ERROR_CODES.invalid_params;
}

/** Run the funnel. Never throws for provider failures; engine failures end the run early. */
export async function runFunnel(options: FunnelOptions): Promise<FunnelResult> {
  const now = options.now ?? (() => performance.now());
  const sleep = options.sleep ?? defaultSleep;
  const maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
  const margin = options.margin ?? DEFAULT_MARGIN;
  const skepticOn = options.skeptic === true;
  const started = now();
  const runAbort = new AbortController();
  const outerSignal = options.signal;
  const onOuterAbort = (): void => runAbort.abort(outerSignal?.reason);
  if (outerSignal) {
    if (outerSignal.aborted) runAbort.abort(outerSignal.reason);
    else outerSignal.addEventListener('abort', onOuterAbort, { once: true });
  }
  const signal = runAbort.signal;
  const receipt = new ReceiptBuilder({
    provider: options.provider.id,
    model: options.provider.model,
    priceTableDate: options.price.date,
    budgetMicros: options.budget.limitMicros,
    candidates: options.candidates.length,
    skeptic: skepticOn,
  });
  const judgeOf = (role: JudgeRoleName): Judge => ({
    kind: 'byok',
    role,
    provider: options.provider.id,
    model: options.provider.model,
    prompt: role === 'hunter' ? PROMPT_VERSION : SKEPTIC_PROMPT_VERSION,
  });
  const outcomes = new Array<CandidateOutcome | undefined>(options.candidates.length);
  let engineError: Error | undefined;
  /** The smallest worst case of a hunter call the budget had no room for. */
  let smallestUnfit = Infinity;
  let next = 0;
  const limiter = new CallLimiter(options.concurrency);
  const breaker = new ProviderBreaker(sleep, now);
  const stopRule = new StopRule();
  let stopped: ProviderStop | undefined;
  /** A pause ends early when the run is cancelled or its calls have ended. */
  const pause = AbortSignal.any([signal, breaker.ended]);
  /** Resolved when a reservation is settled, kept or released: a waiting call may fit now. */
  let budgetFreed: { promise: Promise<void>; resolve: () => void } | undefined;
  const budgetChanged = (): void => {
    const freed = budgetFreed;
    budgetFreed = undefined;
    freed?.resolve();
  };
  /**
   * Reserve a call's worst case. While other calls hold reservations, a call that does not fit
   * waits for one of them to settle (it usually costs less than its worst case); it ends `budget`
   * only when it does not fit with nothing else reserved.
   */
  const reserve = async (micros: number): Promise<Reservation | undefined> => {
    if (!Number.isFinite(micros)) return undefined;
    for (;;) {
      const reservation = options.budget.reserve(micros);
      if (reservation || options.budget.reservedMicros === 0 || signal.aborted) return reservation;
      if (!budgetFreed) {
        let resolve: () => void = () => undefined;
        const promise = new Promise<void>((r) => {
          resolve = r;
        });
        budgetFreed = { promise, resolve };
      }
      await budgetFreed.promise;
    }
  };

  const event = (line: string): void => options.onEvent?.(line);
  /** Hand an answer that was not used to the rejected-answer store; a store failure changes nothing. */
  const reject = (answer: RejectedAnswer): void => {
    try {
      options.onRejected?.(answer);
    } catch {
      // The store is for the user's own reading; the run does not depend on it.
    }
  };
  const failEngine = (error: unknown): void => {
    engineError ??= error instanceof Error ? error : new Error(String(error));
    runAbort.abort(engineError);
  };

  /** Tell the limiter and the breaker how a sent call went, and say so when their state changes. */
  const paced = (id: string, report: CallReport, throttled: boolean, probe: boolean): void => {
    if (throttled) {
      const lowered = limiter.throttled();
      if (lowered !== undefined) event(`${id}: the provider is busy; at most ${lowered} call${lowered === 1 ? '' : 's'} in flight now`);
    } else if (report === 'answered') {
      limiter.succeeded();
    }
    const change = breaker.report(report, probe);
    if (change === 'opened') {
      event(`the provider failed ${BREAKER_THRESHOLD_TEXT} in a row (network or server errors); one probe call in ${PROBE_DELAY_TEXT}`);
    } else if (change === 'resumed') {
      event('the provider answered the probe call; judging goes on');
    } else if (change === 'stopped') {
      event('the provider failed the probe call too; no more calls are sent, and the candidates left end not judged (provider_error)');
    }
  };

  /** End the calls of the run: those in flight finish, and no other is sent. */
  const endCalls = (stop: ProviderStop): void => {
    if (stopped) return;
    stopped = stop;
    breaker.stop();
    options.onStopped?.(stop);
  };

  /** The result of a call that is not sent, because the calls of the run have ended. */
  const unsent = (): CallResult => ({ kind: 'failed', reason: 'provider_error', detail: stopped ? STOPPED_DETAIL : BREAKER_DETAIL });

  /**
   * One model call: wait for the breaker and a slot in flight, reserve its worst case, send it,
   * settle what it cost, retry after a rate limit, an overload, a server or a network error.
   * Every call sent is in the receipt and in `spend`.
   */
  const call = async (
    role: JudgeRoleName,
    id: string,
    request: { system: string; previous?: ProviderTurn[]; user: string },
    spend: Spend,
    followUp = false,
  ): Promise<CallResult> => {
    const inputUpper = inputTokensUpperBound(request.system, request.user, request.previous);
    /** The provider's error of the last attempt, which a retry follows. */
    let failed: ProviderError | undefined;
    for (let attempt = 0; ; attempt++) {
      if (signal.aborted || !(await limiter.acquire(signal))) return { kind: 'failed', reason: 'cancelled' };
      let retryIn = 0;
      try {
        // Asked with a slot in hand, so no call admitted before the breaker opened is still
        // waiting to be sent; the probe holds its slot while it waits.
        const admission = await breaker.admit(signal);
        if (admission === 'stopped') return unsent();
        const probe = admission === 'probe';
        if (signal.aborted) {
          if (probe) breaker.abandonProbe();
          return { kind: 'failed', reason: 'cancelled' };
        }
        const sent = await send(role, id, request, spend, inputUpper, { followUp: followUp && attempt === 0, retry: attempt > 0 }, probe);
        if (failed && sent.kind === 'failed' && sent.reason === 'budget') {
          // The budget had room for this call until the provider failed it: that is why it has no answer.
          if (failed.message !== stopped?.message) {
            event(`${id}: provider error (${failed.message}) (${role}); the budget has no room for another try`);
          }
          return { kind: 'failed', reason: 'provider_error', detail: failed.kind };
        }
        if (sent.kind !== 'retry') return sent;
        failed = sent.error;
        if (attempt >= maxRetries || breaker.stopped) {
          const stop = attempt >= maxRetries ? stopRule.gaveUp(id, sent.error) : undefined;
          if (stop) endCalls(stop);
          if (sent.error.message !== stopped?.message) event(`${id}: provider error (${sent.error.message}) (${role})`);
          return { kind: 'failed', reason: 'provider_error', detail: sent.error.kind };
        }
        retryIn = sent.error.retryAfterMs ?? Math.min(MAX_BACKOFF_MS, FIRST_BACKOFF_MS * 2 ** attempt);
        event(`${id}: ${sent.error.kind}, retrying in ${Math.round(retryIn / 100) / 10} s (${role})`);
      } finally {
        limiter.release();
      }
      await sleep(retryIn, pause);
    }
  };

  /**
   * Send one attempt of a call: its result, or the retryable error to retry after. The receipt
   * counts the attempt as a follow-up turn or a retry (`counts`) only once it is sent, after its
   * reservation: a retry the breaker stops, or whose worst case does not fit, was never sent.
   */
  const send = async (
    role: JudgeRoleName,
    id: string,
    request: { system: string; previous?: ProviderTurn[]; user: string },
    spend: Spend,
    inputUpper: number,
    counts: { followUp: boolean; retry: boolean },
    probe: boolean,
  ): Promise<CallResult | { kind: 'retry'; error: ProviderError }> => {
    const worst = worstCaseCost(options.price, inputUpper, options.maxOutputTokens, margin);
    const reservation = await reserve(worst);
    if (!reservation) {
      if (probe) breaker.abandonProbe();
      if (signal.aborted) return { kind: 'failed', reason: 'cancelled' };
      if (role === 'hunter') smallestUnfit = Math.min(smallestUnfit, worst);
      return { kind: 'failed', reason: 'budget', detail: 'the worst case of this call does not fit in what is left of the budget' };
    }
    if (breaker.stopped) {
      // The calls of the run ended while this one waited for room in the budget.
      options.budget.release(reservation);
      budgetChanged();
      return unsent();
    }
    if (counts.followUp) receipt.followUp();
    if (counts.retry) receipt.retry(role);
    const callSignal = AbortSignal.any([signal, AbortSignal.timeout(options.timeoutMs)]);
    try {
      const outcome = await options.provider.complete({
        system: request.system,
        ...(request.previous ? { previous: request.previous } : {}),
        user: request.user,
        maxOutputTokens: options.maxOutputTokens,
        signal: callSignal,
      });
      const cost = outcome.usage ? usageCost(options.price, outcome.usage) : { micros: reservation.micros, upperBound: true };
      if (outcome.usage) options.budget.settle(reservation, cost.micros);
      else options.budget.keep(reservation);
      budgetChanged();
      receipt.call(cost, outcome.usage, false, role);
      spend.add(outcome.usage, cost);
      stopRule.answered();
      paced(id, 'answered', false, probe);
      if (outcome.kind === 'refused') return { kind: 'refused', ...(outcome.category === undefined ? {} : { category: outcome.category }) };
      return { kind: 'text', text: outcome.text, stopReason: outcome.stopReason };
    } catch (error) {
      if (!(error instanceof ProviderError)) {
        // An unexpected failure: assume the worst about billing.
        options.budget.keep(reservation);
        budgetChanged();
        const cost = { micros: reservation.micros, upperBound: true };
        receipt.call(cost, null, true, role);
        spend.add(null, cost);
        if (signal.aborted && probe) breaker.abandonProbe();
        else paced(id, 'other', false, probe);
        event(`${id}: unexpected error (${role})`);
        return { kind: 'failed', reason: 'provider_error', detail: 'unexpected error' };
      }
      let cost: Cost;
      if (error.usage) {
        cost = usageCost(options.price, error.usage);
        options.budget.settle(reservation, cost.micros);
      } else if (error.mayBeBilled) {
        cost = { micros: reservation.micros, upperBound: true };
        options.budget.keep(reservation);
      } else {
        cost = { micros: 0, upperBound: false };
        options.budget.release(reservation);
      }
      budgetChanged();
      receipt.call(cost, error.usage, true, role);
      spend.add(error.usage, cost);
      if (error.kind === 'cancelled' || (signal.aborted && error.kind !== 'timeout')) {
        if (probe) breaker.abandonProbe();
        return { kind: 'failed', reason: 'cancelled' };
      }
      const stop = stopRule.failed(id, error);
      if (stop) endCalls(stop);
      else paced(id, reportOf(error.kind), error.kind === 'rate_limited' || error.kind === 'overloaded', probe);
      if (error.kind === 'timeout') {
        event(`${id}: the call timed out (${role})`);
        return { kind: 'failed', reason: 'timeout' };
      }
      if (error.retryable) return { kind: 'retry', error };
      if (error.message !== stopped?.message) event(`${id}: provider error (${error.message}) (${role})`);
      return { kind: 'failed', reason: 'provider_error', detail: error.kind };
    }
  };

  /** Say that the model refused, and what about when the provider says so; returns the detail. */
  const saidRefused = (id: string, category: string | undefined, role: JudgeRoleName): { detail?: string } => {
    const about = category === undefined ? '' : ` (category ${category})`;
    event(`${id}: the model refused${about}${role === 'skeptic' ? ' (skeptic)' : ''}`);
    return category === undefined ? {} : { detail: `category ${category}` };
  };

  /** Say that malformed notes were left out of an answer that is used. */
  const saidLeftOut = (id: string, leftOut: number): void => {
    if (leftOut > 0) event(`${id}: left ${leftOut} malformed note(s) out of the answer; they decide nothing, and its other atoms are used`);
  };

  /** The hunter's answer for one slice, asked again once for missing load-bearing atoms. */
  const hunt = async (id: string, slice: SliceResult): Promise<HunterAnswer> => {
    const spend = new Spend();
    const usage = (): CallUsage | undefined => spend.usage(options.price.date);
    const user = buildUserPrompt(slice);
    const first = await call('hunter', id, { system: SYSTEM_PROMPT, user }, spend);
    if (first.kind === 'failed') return { notJudged: first.reason, ...(first.detail ? { detail: first.detail } : {}), usage: usage() };
    if (first.kind === 'refused') return { notJudged: 'refused', ...saidRefused(id, first.category, 'hunter'), usage: usage() };
    const answer = readAnswer(first, options.maxOutputTokens, (text) => parseAnswer(text, slice));
    if (!answer.ok) {
      reject({ id, role: 'hunter', turn: 'first', reason: answer.reason, stopReason: first.stopReason, text: first.text });
      event(`${id}: invalid answer (${answer.reason})`);
      return { notJudged: 'invalid_output', detail: answer.reason, usage: usage() };
    }
    saidLeftOut(id, answer.leftOut);
    const missing = missingLoadBearing(answer.atoms);
    if (missing.length === 0) return { atoms: answer.atoms, followUp: 'none', usage: usage() };
    event(`${id}: the answer leaves out ${missing.join(', ')}; asking once more`);
    const previous: ProviderTurn[] = [
      { role: 'user', content: user },
      { role: 'assistant', content: first.text },
    ];
    const second = await call('hunter', id, { system: SYSTEM_PROMPT, previous, user: buildFollowUp(slice, missing) }, spend, true);
    if (second.kind !== 'text') {
      if (second.kind === 'refused') saidRefused(id, second.category, 'hunter');
      const why = second.kind === 'refused' ? 'refused' : second.reason;
      event(`${id}: the follow-up was not answered (${why}); the first answer is submitted`);
      return { atoms: answer.atoms, followUp: 'not_answered', followUpFailure: why, usage: usage() };
    }
    const again = readAnswer(second, options.maxOutputTokens, (text) => parseAnswer(text, slice));
    if (!again.ok) {
      reject({ id, role: 'hunter', turn: 'follow-up', reason: again.reason, stopReason: second.stopReason, text: second.text });
      event(`${id}: invalid follow-up answer (${again.reason}); the first answer is submitted`);
      return { atoms: answer.atoms, followUp: 'not_answered', usage: usage() };
    }
    saidLeftOut(id, again.leftOut);
    return { atoms: again.atoms, followUp: 'answered', usage: usage() };
  };

  /** The skeptic's answer for one slice. */
  const doubt = async (id: string, slice: SliceResult): Promise<RoleAnswer> => {
    const spend = new Spend();
    const usage = (): CallUsage | undefined => spend.usage(options.price.date);
    const answer = await call('skeptic', id, { system: SKEPTIC_SYSTEM_PROMPT, user: buildSkepticPrompt(slice) }, spend);
    if (answer.kind === 'failed') return { notJudged: answer.reason, ...(answer.detail ? { detail: answer.detail } : {}), usage: usage() };
    if (answer.kind === 'refused') return { notJudged: 'refused', ...saidRefused(id, answer.category, 'skeptic'), usage: usage() };
    const parsed = readAnswer(answer, options.maxOutputTokens, (text) => parseSkepticAnswer(text, slice));
    if (!parsed.ok) {
      reject({ id, role: 'skeptic', turn: 'first', reason: parsed.reason, stopReason: answer.stopReason, text: answer.text });
      event(`${id}: invalid skeptic answer (${parsed.reason})`);
      return { notJudged: 'invalid_output', detail: parsed.reason, usage: usage() };
    }
    return { atoms: parsed.atoms, usage: usage() };
  };

  /**
   * Submit one role's answer. The engine reads atoms strictly and refuses a malformed submission
   * whole (`invalid_params`), recording nothing: that answer is then submitted as not judged,
   * `invalid_output`, with what it cost, so one bad answer never ends the run. Any other failure
   * (or a refused not-judged record) is the engine's: the run stops. No verdict when the engine
   * failed, now or earlier.
   */
  const submit = async (id: string, role: JudgeRoleName, answer: HunterAnswer): Promise<Submitted> => {
    if (engineError) return { answer };
    const send = (a: RoleAnswer): Promise<SubmitClaimsResult> => {
      const base = { scan_id: options.scanId, id, judge: judgeOf(role), ...(a.usage ? { usage: a.usage } : {}) };
      const params: SubmitClaimsParams = 'atoms' in a ? { ...base, atoms: a.atoms } : { ...base, not_judged: a.notJudged };
      return options.engine.submitClaims(params);
    };
    try {
      return { answer, verdict: await send(answer) };
    } catch (error) {
      if (!('atoms' in answer) || !refusedParams(error)) {
        failEngine(error);
        return { answer };
      }
      const why = error.message.slice(0, MAX_REFUSAL_CHARS);
      reject({
        id,
        role,
        turn: answer.followUp === 'answered' ? 'follow-up' : 'first',
        reason: `the engine refused the answer: ${why}`,
        stopReason: null,
        text: JSON.stringify({ atoms: answer.atoms }),
      });
      event(`${id}: the engine refused the ${role}'s answer (${why}); it is recorded as not judged (invalid_output)`);
      const refused: RoleAnswer = {
        notJudged: 'invalid_output',
        detail: `the engine refused the answer: ${why}`,
        ...(answer.usage ? { usage: answer.usage } : {}),
      };
      try {
        return { answer: refused, verdict: await send(refused) };
      } catch (again) {
        failEngine(again);
        return { answer: refused };
      }
    }
  };

  /** The hunter's state of one candidate, from its answer and the engine's verdict. */
  const hunterOutcome = (id: string, answer: HunterAnswer, verdict: SubmitClaimsResult | undefined): CandidateOutcome => {
    const recorded = verdict ? { tier: verdict.tier, ...(verdict.blocking_cause ? { blockingCause: verdict.blocking_cause } : {}) } : {};
    if (!verdict) {
      const reason: NotJudgedReason = 'notJudged' in answer ? answer.notJudged : 'cancelled';
      return { id, state: 'not_judged', reason, detail: ENGINE_FAILED };
    }
    if ('notJudged' in answer) {
      return { id, state: 'not_judged', reason: answer.notJudged, ...(answer.detail ? { detail: answer.detail } : {}), ...recorded };
    }
    const refused: ClaimAtomKind[] = [];
    for (const check of verdict.atoms) {
      const atom = answer.atoms[check.index];
      if (!check.verified && atom && !JUDGEMENT_ONLY.has(atom.atom) && !refused.includes(atom.atom)) refused.push(atom.atom);
    }
    return {
      id,
      state: 'judged',
      tier: verdict.tier,
      ...(verdict.blocking_cause ? { blockingCause: verdict.blocking_cause } : {}),
      declined: answer.atoms.some((a) => a.atom === 'decline'),
      missing: missingLoadBearing(answer.atoms),
      refused,
      ...(verdict.guarded_chop ? { guardedChop: { ...verdict.guarded_chop } } : {}),
      followUp: answer.followUp ?? 'none',
      ...(answer.followUpFailure ? { followUpFailure: answer.followUpFailure } : {}),
    };
  };

  /** The skeptic's state of one candidate, from its answer and the engine's verdict. */
  const skepticOutcome = (id: string, answer: RoleAnswer, verdict: SubmitClaimsResult): SkepticOutcome => {
    if ('notJudged' in answer) {
      return { state: 'not_judged', reason: answer.notJudged, ...(answer.detail ? { detail: answer.detail } : {}) };
    }
    const objection = answer.atoms.find(
      (a): a is Extract<ClaimAtom, { atom: 'neutralizer_at' }> => a.atom === 'neutralizer_at',
    );
    if (!objection) return { state: 'no_objection' };
    const node = verdict.objection?.node ?? objection.node.node;
    const mechanism = verdict.objection?.mechanism ?? objection.mechanism;
    const place = verdict.objection?.location ? { location: { ...verdict.objection.location } } : {};
    const certified =
      verdict.objection?.state === 'certified' ||
      (!verdict.objection && verdict.tier === 'unresolved' && verdict.blocking_cause === 'judge-objection');
    if (certified) {
      const reason = verdict.objection?.reason ?? 'the engine accepted the objection';
      event(`${id}: the engine certified the skeptic's ${mechanism} objection at node ${node}; the finding is Unresolved`);
      return { state: 'certified', node, mechanism, reason, ...place };
    }
    if (verdict.objection?.state === 'disputed') {
      const reason = verdict.objection.reason;
      event(`${id}: the skeptic disputed the finding (${mechanism}) at node ${node}; the engine could not certify it (${reason}), so it stays listed`);
      return { state: 'disputed', node, mechanism, reason, ...place };
    }
    // The check of the objection's own atom says why it was refused (the node it cited).
    const index = answer.atoms.indexOf(objection);
    const reason =
      verdict.atoms.find((c) => c.index === index)?.reason ?? verdict.objection?.reason ?? 'the engine did not accept the objection';
    event(`${id}: the skeptic's objection at node ${node} was refused (${reason})`);
    return { state: 'refused', node, mechanism, reason };
  };

  const judgeOne = async (index: number, id: string): Promise<void> => {
    let slice: SliceResult | undefined;
    if (!signal.aborted) {
      try {
        slice = await options.engine.slice({ scan_id: options.scanId, id, max_chars: SLICE_MAX_CHARS });
      } catch (error) {
        failEngine(error);
      }
    }
    // The skeptic needs only the slice: its call goes out alongside the hunter's. The engine still
    // gets the hunter's answer first, so a candidate's records are in the same order either way.
    const hunting: Promise<HunterAnswer> = slice ? hunt(id, slice) : Promise.resolve({ notJudged: 'cancelled' });
    const doubting: Promise<RoleAnswer> | undefined =
      skepticOn && slice && !signal.aborted ? doubt(id, slice) : undefined;
    const hunted = await hunting;
    const recorded = await submit(id, 'hunter', hunted);
    let outcome = hunterOutcome(id, recorded.answer, recorded.verdict);
    outcomes[index] = outcome;
    const doubted = doubting ? await doubting : ({ notJudged: 'cancelled' } as const);
    if (!skepticOn || !recorded.verdict) return;

    const skeptic = await submit(id, 'skeptic', doubted);
    const objected = skeptic.verdict;
    if (!objected) {
      const reason: NotJudgedReason = 'notJudged' in skeptic.answer ? skeptic.answer.notJudged : 'cancelled';
      outcomes[index] = { ...outcome, skeptic: { state: 'not_judged', reason, detail: ENGINE_FAILED } };
      return;
    }
    outcome = {
      ...outcome,
      tier: objected.tier,
      skeptic: skepticOutcome(id, skeptic.answer, objected),
    };
    if (objected.blocking_cause) outcome.blockingCause = objected.blocking_cause;
    else delete outcome.blockingCause;
    outcomes[index] = outcome;
  };

  const worker = async (): Promise<void> => {
    for (;;) {
      const index = next++;
      if (index >= options.candidates.length) return;
      const id = options.candidates[index] as string;
      await judgeOne(index, id);
    }
  };

  try {
    const workers = Math.max(1, Math.min(options.concurrency, options.candidates.length));
    await Promise.all(Array.from({ length: workers }, () => worker()));
  } finally {
    outerSignal?.removeEventListener('abort', onOuterAbort);
  }

  const final = outcomes.map((outcome, index) => {
    if (outcome) return outcome;
    // Defensive: a candidate no worker reached (cannot happen) still ends in one state.
    const id = options.candidates[index] as string;
    return { id, state: 'not_judged', reason: 'cancelled' } as CandidateOutcome;
  });
  const result: FunnelResult = {
    outcomes: final,
    receipt: receipt.finish(options.budget, Math.round(now() - started), final),
  };
  if (smallestUnfit < Infinity && result.receipt.byRole.hunter.calls === 0) result.smallestCallMicros = smallestUnfit;
  if (engineError) result.engineError = engineError;
  return result;
}
