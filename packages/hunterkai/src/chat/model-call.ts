/**
 * One metered model call, as every chat and fix turn makes it.
 *
 * Before anything is sent, the call's worst case is reserved against the session budget: every
 * byte of the request counted as an input token at the dearest input rate, plus the output cap,
 * times a margin. A call that does not fit is never sent. When the call ends, the reservation
 * settles at the billed usage, is kept in full (the call may have been billed but no usage came
 * back) or is released (the provider rejected it before any work), and the cost is reported.
 *
 * A rate limit, an overload, a server error or a network failure is retried a bounded number of
 * times after a pause; every try reserves its own worst case again. A cancel or a timeout is
 * never retried.
 *
 * @module
 */

import { ProviderError } from '../byok/provider.js';
import { errorMessage } from '../errors.js';
import { isRefusal, requestTokensUpperBound, type CallCost, type ChatMeter } from './meter.js';
import type { ChatMessage } from './messages.js';
import type { ChatModelClient, ChatModelResponse, ToolDefinition } from './model/types.js';

/** What one call sends. */
export interface CallRequest {
  readonly system: string;
  readonly messages: readonly ChatMessage[];
  readonly tools: readonly ToolDefinition[];
  readonly maxOutputTokens: number;
}

/** How one call runs. */
export interface MeteredCallOptions {
  readonly client: ChatModelClient;
  readonly meter: ChatMeter;
  readonly request: CallRequest;
  /** The turn's signal: a cancel aborts the call. */
  readonly signal: AbortSignal;
  /** Total time limit of one try. */
  readonly timeoutMs: number;
  /** Tries after the first one, for retryable failures. */
  readonly maxRetries: number;
  /** Receives each text delta of the answer. */
  readonly onText?: (delta: string) => void;
  /** Receives the cost of every try that was sent. */
  readonly onCost: (cost: CallCost) => void;
  /** Receives one line before each retry. */
  readonly onRetry?: (line: string) => void;
  /** Receives the line a model client attached to its answer (how it had to adapt). */
  readonly onNotice?: (line: string) => void;
  /** Waits before a retry; resolves early when the signal aborts. */
  readonly sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
}

/** The end of a call. */
export type MeteredCallResult =
  | { readonly kind: 'answer'; readonly response: ChatModelResponse }
  /** The worst case did not fit in the budget; nothing was sent. */
  | { readonly kind: 'budget'; readonly message: string }
  | { readonly kind: 'failed'; readonly error: ProviderError; readonly cancelled: boolean };

/** Longest pause before a retry. */
const MAX_BACKOFF_MS = 30_000;

/** Wait `ms`, or less when `signal` aborts. */
export function abortableSleep(ms: number, signal: AbortSignal): Promise<void> {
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

/** The input-token upper bound of a request, from its serialized parts. */
export function callInputUpperBound(request: CallRequest): number {
  return requestTokensUpperBound(
    [request.system, JSON.stringify(request.messages), JSON.stringify(request.tools)],
    request.messages.length,
  );
}

/** The worst-case cost of a request, in micro-dollars. */
export function callWorstCase(meter: ChatMeter, request: CallRequest): number {
  return meter.worstCase(callInputUpperBound(request), request.maxOutputTokens);
}

function cancelledError(): ProviderError {
  return new ProviderError('cancelled', 'the call was cancelled');
}

/** Make one call under the budget. Never throws. */
export async function meteredCall(options: MeteredCallOptions): Promise<MeteredCallResult> {
  const sleep = options.sleep ?? abortableSleep;
  for (let attempt = 0; ; attempt++) {
    if (options.signal.aborted) return { kind: 'failed', error: cancelledError(), cancelled: true };
    const worst = callWorstCase(options.meter, options.request);
    const reservation = options.meter.reserve(worst);
    if (isRefusal(reservation)) return { kind: 'budget', message: reservation.message };
    const signal = AbortSignal.any([options.signal, AbortSignal.timeout(options.timeoutMs)]);
    let response: ChatModelResponse;
    try {
      response = await options.client.stream(
        {
          system: options.request.system,
          messages: options.request.messages,
          tools: options.request.tools,
          maxOutputTokens: options.request.maxOutputTokens,
          signal,
        },
        (delta) => {
          if (delta !== '') options.onText?.(delta);
        },
      );
    } catch (thrown) {
      const error =
        thrown instanceof ProviderError
          ? thrown
          : new ProviderError('invalid_response', `unexpected failure while reading the answer: ${errorMessage(thrown)}`);
      options.onCost(options.meter.settleFailure(reservation, thrown));
      const cancelled = error.kind === 'cancelled' || (options.signal.aborted && error.kind !== 'timeout');
      if (cancelled) return { kind: 'failed', error, cancelled: true };
      if (error.retryable && attempt < options.maxRetries) {
        const pause = Math.min(MAX_BACKOFF_MS, error.retryAfterMs ?? 1000 * 2 ** attempt);
        options.onRetry?.(`${error.message}; retrying in ${(pause / 1000).toFixed(1)} s`);
        await sleep(pause, options.signal);
        continue;
      }
      return { kind: 'failed', error, cancelled: false };
    }
    options.onCost(options.meter.settle(reservation, response.usage));
    if (response.notice !== undefined) options.onNotice?.(response.notice);
    return { kind: 'answer', response };
  }
}
