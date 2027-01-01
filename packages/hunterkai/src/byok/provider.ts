/**
 * The model-provider interface of the BYOK funnel.
 *
 * A provider sends one prompt and returns the text, a refusal, or a [`ProviderError`] that says
 * whether the provider may have billed the call. The funnel uses that to settle the call's budget
 * reservation: a call that may have been billed keeps its worst-case reservation.
 *
 * @module
 */

import type { ProviderId } from '../config.js';
import { redactor } from '../redact.js';

/** An earlier turn of the same conversation. */
export interface ProviderTurn {
  role: 'user' | 'assistant';
  content: string;
}

/** One prompt to send. */
export interface ProviderRequest {
  /** Fixed system prompt written by HunterKai. */
  system: string;
  /**
   * Earlier turns of the same conversation, oldest first, sent before `user`: a follow-up turn
   * carries the first question and the model's own answer. Absent for a first turn.
   */
  previous?: readonly ProviderTurn[];
  /** The user message (engine-rendered, redacted slice, or a follow-up HunterKai wrote). */
  user: string;
  /** Hard cap on output tokens, enforced by the provider's API. */
  maxOutputTokens: number;
  /** Aborts the call (timeout or user cancel). */
  signal: AbortSignal;
}

/** Billed token counts of one call. */
export interface ProviderUsage {
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
}

/** What a call returned. */
export type ProviderOutcome =
  | { kind: 'text'; text: string; usage: ProviderUsage | null; stopReason: string | null }
  /** `category`: what the refusal is about, only as one of the words the provider documents. */
  | { kind: 'refused'; usage: ProviderUsage | null; category?: string };

/** Why a call failed. */
export type ProviderFailure =
  | 'rate_limited'
  | 'overloaded'
  | 'server_error'
  | 'client_error'
  | 'auth_error'
  | 'timeout'
  | 'network'
  | 'cut_stream'
  | 'invalid_response'
  | 'cancelled';

/** Failures that may have been billed: the call reached the model or the outcome is unknown. */
const MAY_BE_BILLED: ReadonlySet<ProviderFailure> = new Set([
  'server_error',
  'timeout',
  'network',
  'cut_stream',
  'invalid_response',
  'cancelled',
]);

/** Failures worth retrying after a pause. */
const RETRYABLE: ReadonlySet<ProviderFailure> = new Set(['rate_limited', 'overloaded', 'server_error', 'network']);

/** A failed provider call. The message is redacted. */
export class ProviderError extends Error {
  readonly kind: ProviderFailure;
  /** HTTP status, when there was a response. */
  readonly status: number | undefined;
  /** Delay the provider asked for before a retry. */
  readonly retryAfterMs: number | undefined;
  /** Usage the provider reported despite the failure, if any. */
  readonly usage: ProviderUsage | null;

  constructor(
    kind: ProviderFailure,
    message: string,
    details: { status?: number; retryAfterMs?: number; usage?: ProviderUsage | null; cause?: unknown } = {},
  ) {
    super(redactor.redact(message), details.cause === undefined ? undefined : { cause: details.cause });
    this.name = 'ProviderError';
    this.kind = kind;
    this.status = details.status;
    this.retryAfterMs = details.retryAfterMs;
    this.usage = details.usage ?? null;
  }

  /** True when the provider may have billed this call. */
  get mayBeBilled(): boolean {
    return MAY_BE_BILLED.has(this.kind);
  }

  /** True when a retry may succeed. */
  get retryable(): boolean {
    return RETRYABLE.has(this.kind);
  }
}

/** A model provider. */
export interface Provider {
  readonly id: ProviderId;
  readonly model: string;
  complete(request: ProviderRequest): Promise<ProviderOutcome>;
}

/** The `fetch` function providers use (injectable for tests). */
export type FetchFn = typeof globalThis.fetch;

/**
 * Parse a `retry-after` header (seconds or an HTTP date) into milliseconds, whatever their number:
 * the caller decides which wait is too long.
 */
export function parseRetryAfter(value: string | null, now: number = Date.now()): number | undefined {
  if (value === null) return undefined;
  const trimmed = value.trim();
  let ms: number | undefined;
  if (/^\d+(\.\d+)?$/.test(trimmed)) ms = Number(trimmed) * 1000;
  else {
    const at = Date.parse(trimmed);
    if (!Number.isNaN(at)) ms = at - now;
  }
  if (ms === undefined || !Number.isFinite(ms)) return undefined;
  return Math.max(ms, 0);
}

/** Map an HTTP error status to a failure kind. */
export function failureForStatus(status: number): ProviderFailure {
  if (status === 429) return 'rate_limited';
  if (status === 503 || status === 529) return 'overloaded';
  if (status === 401 || status === 403) return 'auth_error';
  if (status >= 500) return 'server_error';
  return 'client_error';
}

/** The codes of the errors by which Node's `fetch` gives up waiting for the header or the rest of a response. */
const FETCH_TIMEOUT_CODES: ReadonlySet<unknown> = new Set(['UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT']);

/** True when `fetch` itself gave up waiting for the response. The provider has the request and may bill it. */
function gaveUpWaiting(error: unknown): boolean {
  const cause: unknown = error instanceof Error ? error.cause : undefined;
  return typeof cause === 'object' && cause !== null && 'code' in cause && FETCH_TIMEOUT_CODES.has(cause.code);
}

/** Turn an exception thrown by `fetch` or a body read into a provider error. */
export function failureFromThrown(error: unknown, signal: AbortSignal, phase: 'request' | 'body'): ProviderError {
  if (signal.aborted) {
    const reason = signal.reason as { name?: unknown } | undefined;
    if (reason && reason.name === 'TimeoutError') {
      return new ProviderError('timeout', 'the provider did not answer in time', { cause: error });
    }
    return new ProviderError('cancelled', 'the call was cancelled', { cause: error });
  }
  if (gaveUpWaiting(error)) {
    return new ProviderError('timeout', 'the provider did not answer in time', { cause: error });
  }
  if (phase === 'body') {
    return new ProviderError('cut_stream', 'the response was cut off before it was complete', { cause: error });
  }
  return new ProviderError('network', 'the provider could not be reached', { cause: error });
}

/** Largest response body a provider reads (8 MiB): an answer is a few kilobytes of claim atoms. */
export const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

/** The body was larger than allowed. */
export class BodyTooLargeError extends Error {
  constructor() {
    super('the response body is too large');
    this.name = 'BodyTooLargeError';
  }
}

/**
 * Read a response body as UTF-8 text, stopping (and cancelling the stream) once it exceeds
 * `maxBytes`, so a misbehaving endpoint cannot exhaust memory.
 */
export async function readBodyBounded(response: Response, maxBytes: number): Promise<string> {
  const body = response.body;
  if (!body) return '';
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new BodyTooLargeError();
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** Read a successful response's body, mapping failures to provider errors. */
export async function readResponseText(response: Response, signal: AbortSignal): Promise<string> {
  try {
    return await readBodyBounded(response, MAX_RESPONSE_BYTES);
  } catch (error) {
    if (error instanceof BodyTooLargeError) {
      throw new ProviderError('invalid_response', 'the provider response is too large');
    }
    throw failureFromThrown(error, signal, 'body');
  }
}

/** The start of `text`, redacted before it is cut: a key that crosses the cut would not be found. */
function excerpt(text: string): string {
  return redactor.redact(text).slice(0, 300);
}

/** Read an error response's message without echoing more than a short, redacted excerpt. */
export async function errorExcerpt(response: Response): Promise<string> {
  try {
    const text = await readBodyBounded(response, 16 * 1024);
    try {
      const parsed = JSON.parse(text) as { error?: { message?: unknown; type?: unknown } | string };
      const err = parsed.error;
      if (typeof err === 'string') return excerpt(err);
      if (err && typeof err.message === 'string') return excerpt(err.message);
    } catch {
      // Not JSON: fall through to the raw excerpt.
    }
    return excerpt(text);
  } catch {
    return '';
  }
}

/** True for a non-negative integer. */
function isTokenCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

/** A non-negative integer from an untrusted usage field, or 0. */
export function tokenCount(value: unknown): number {
  return isTokenCount(value) ? value : 0;
}

/**
 * The usage of an answered call, from the untrusted counts of its response; or `null` when they
 * cannot be what was billed: a count is not a non-negative integer, no input is counted although
 * every call sends a prompt, or no output although `answer` holds text. The call then keeps its
 * reservation. With such a count read as 0, calls could go on past the budget.
 */
export function billedUsage(counts: Record<keyof ProviderUsage, unknown>, answer: string): ProviderUsage | null {
  const { inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens } = counts;
  if (!isTokenCount(inputTokens) || !isTokenCount(outputTokens) || !isTokenCount(cacheReadTokens) || !isTokenCount(cacheWriteTokens)) {
    return null;
  }
  if (inputTokens + cacheReadTokens + cacheWriteTokens === 0 || (outputTokens === 0 && answer !== '')) return null;
  return { inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens };
}
