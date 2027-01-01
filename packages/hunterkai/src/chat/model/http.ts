/**
 * One streamed POST to a model endpoint: the request, HTTP error mapping, and an idle timer that
 * fails a stream which stops sending.
 *
 * Failures become [`ProviderError`]s with the same kinds the BYOK funnel uses, so the budget
 * layer knows whether the call may have been billed. Error messages are redacted, and a
 * redirect is an error: a key must never be sent anywhere but the configured endpoint.
 *
 * @module
 */

import {
  BodyTooLargeError,
  ProviderError,
  errorExcerpt,
  failureForStatus,
  failureFromThrown,
  parseRetryAfter,
  readBodyBounded,
  type FetchFn,
} from '../../byok/provider.js';
import { DEFAULT_STREAM_LIMITS, StreamLimitError, readEventStream, type StreamEvent, type StreamLimits } from './event-stream.js';

/** What one streamed call needs. */
export interface StreamCall {
  readonly fetch: FetchFn;
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  /** The caller's signal (cancel and total time limit). */
  readonly signal: AbortSignal;
  /** Fail when nothing arrives for this long (0: never). */
  readonly idleTimeoutMs: number;
  /** Names the endpoint in error messages ("the Anthropic API", "the provider"). */
  readonly label: string;
  readonly limits?: StreamLimits;
}

/** An answer that is being received. */
export type OpenedStream =
  | { readonly kind: 'events'; readonly events: AsyncGenerator<StreamEvent, void, undefined> }
  | { readonly kind: 'json'; readonly text: string };

/** A response being read, with the signal that governs it. */
export interface StreamHandle {
  readonly opened: OpenedStream;
  /** The caller's signal combined with the idle timer, for mapping read failures. */
  readonly signal: AbortSignal;
  /** Stop the idle timer. Call it once the stream is done or failed. */
  close(): void;
}

/** Largest non-streamed JSON answer accepted from an endpoint that ignored `stream: true`. */
const MAX_JSON_ANSWER_BYTES = 8 * 1024 * 1024;

/**
 * Send the request and return the event stream. With `allowJson`, an endpoint that answers with a
 * complete JSON body instead of a stream is accepted too (some compatible servers ignore
 * `stream: true`).
 */
export async function openStream(call: StreamCall, allowJson = false): Promise<StreamHandle> {
  const idle = new AbortController();
  const signal = AbortSignal.any([call.signal, idle.signal]);
  let timer: NodeJS.Timeout | undefined;
  const arm = (): void => {
    if (call.idleTimeoutMs <= 0) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      idle.abort(new DOMException(`${call.label} sent nothing for ${call.idleTimeoutMs} ms`, 'TimeoutError'));
    }, call.idleTimeoutMs);
  };
  const close = (): void => {
    if (timer) clearTimeout(timer);
    timer = undefined;
  };
  arm();
  let response: Response;
  try {
    response = await call.fetch(call.url, {
      method: 'POST',
      headers: { ...call.headers },
      body: call.body,
      signal,
      redirect: 'error',
    });
  } catch (error) {
    close();
    throw failureFromThrown(error, signal, 'request');
  }
  if (!response.ok) {
    close();
    const kind = failureForStatus(response.status);
    const excerpt = await errorExcerpt(response);
    const details: { status: number; retryAfterMs?: number } = { status: response.status };
    const retryAfter = parseRetryAfter(response.headers.get('retry-after'));
    if (retryAfter !== undefined) details.retryAfterMs = retryAfter;
    throw new ProviderError(kind, `${call.label} returned HTTP ${response.status}${excerpt ? `: ${excerpt}` : ''}`, details);
  }
  const type = (response.headers.get('content-type') ?? '').toLowerCase();
  if (allowJson && type.includes('application/json')) {
    try {
      const text = await readBodyBounded(response, MAX_JSON_ANSWER_BYTES);
      close();
      return { opened: { kind: 'json', text }, signal, close };
    } catch (error) {
      close();
      if (error instanceof BodyTooLargeError) throw new ProviderError('invalid_response', `the answer of ${call.label} is too large`);
      throw failureFromThrown(error, signal, 'body');
    }
  }
  if (!type.includes('text/event-stream') || !response.body) {
    close();
    await response.body?.cancel().catch(() => undefined);
    throw new ProviderError('invalid_response', `${call.label} did not answer with an event stream`);
  }
  arm();
  return {
    opened: { kind: 'events', events: readEventStream(response.body, call.limits ?? DEFAULT_STREAM_LIMITS, arm, signal) },
    signal,
    close,
  };
}

/** Map a failure while reading a stream to a provider error. */
export function streamFailure(error: unknown, signal: AbortSignal, label: string): ProviderError {
  if (error instanceof ProviderError) return error;
  if (error instanceof StreamLimitError) return new ProviderError('invalid_response', `${label}: ${error.message}`);
  return failureFromThrown(error, signal, 'body');
}

/** Parse one event's JSON data, or fail as an invalid response. */
export function eventJson(data: string, label: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(data);
  } catch {
    throw new ProviderError('invalid_response', `${label} sent an event that is not JSON`);
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ProviderError('invalid_response', `${label} sent an event that is not a JSON object`);
  }
  return value as Record<string, unknown>;
}

/** The origin (`scheme://host[:port]`) of a base URL, for display. */
export function endpointOrigin(baseUrl: string): string {
  try {
    return new URL(baseUrl).origin;
  } catch {
    return 'unknown endpoint';
  }
}
