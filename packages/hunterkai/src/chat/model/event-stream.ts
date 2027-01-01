/**
 * A bounded reader of `text/event-stream` bodies (server-sent events), as both chat APIs stream.
 *
 * It follows the parsing rules of the event-stream format: lines end with CRLF, LF or CR; a line
 * starting with `:` is a comment; `data` lines accumulate; a blank line dispatches the event; a
 * last event without its blank line is discarded. A misbehaving endpoint cannot exhaust memory:
 * the whole body and each event are capped, and the stream is cancelled when a cap is hit.
 *
 * @module
 */

/** One dispatched event. */
export interface StreamEvent {
  /** The `event` field, or `message` when there was none. */
  readonly event: string;
  /** The `data` lines joined with `\n`. */
  readonly data: string;
}

/** Caps of one stream. */
export interface StreamLimits {
  /** Largest body, in bytes. */
  readonly maxBytes: number;
  /** Largest single event (or line), in characters. */
  readonly maxEventChars: number;
}

/** Default caps: 32 MiB per body, 4 MiB per event. */
export const DEFAULT_STREAM_LIMITS: StreamLimits = { maxBytes: 32 * 1024 * 1024, maxEventChars: 4 * 1024 * 1024 };

/** A cap was hit; the stream was cancelled. */
export class StreamLimitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'StreamLimitError';
  }
}

/**
 * Read events from `body`. `onChunk` is called for every chunk received (callers use it to reset
 * an idle timer). Errors of the underlying stream (an abort, a reset connection) propagate. When
 * `signal` aborts, the body is cancelled and its reason is thrown, even if the body itself never
 * learns of the abort.
 */
export async function* readEventStream(
  body: ReadableStream<Uint8Array>,
  limits: StreamLimits = DEFAULT_STREAM_LIMITS,
  onChunk?: () => void,
  signal?: AbortSignal,
): AsyncGenerator<StreamEvent, void, undefined> {
  const reader = body.getReader();
  const onAbort = (): void => {
    void reader.cancel().catch(() => undefined);
  };
  signal?.addEventListener('abort', onAbort, { once: true });
  const aborted = (): unknown => signal?.reason ?? new Error('the stream was aborted');
  const decoder = new TextDecoder('utf-8');
  let total = 0;
  let pending = '';
  let skipLf = false;
  let data: string[] = [];
  let dataChars = 0;
  let eventName = '';
  let finished = false;

  /** Apply one complete line; returns an event when the line was blank and data is pending. */
  const line = (text: string): StreamEvent | undefined => {
    if (text === '') {
      const event = data.length > 0 ? { event: eventName === '' ? 'message' : eventName, data: data.join('\n') } : undefined;
      data = [];
      dataChars = 0;
      eventName = '';
      return event;
    }
    if (text.startsWith(':')) return undefined;
    const colon = text.indexOf(':');
    const field = colon === -1 ? text : text.slice(0, colon);
    let value = colon === -1 ? '' : text.slice(colon + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    if (field === 'data') {
      dataChars += value.length + 1;
      if (dataChars > limits.maxEventChars) throw new StreamLimitError('an event of the stream is too large');
      data.push(value);
    } else if (field === 'event') {
      eventName = value.slice(0, 256);
    }
    return undefined;
  };

  try {
    for (;;) {
      if (signal?.aborted) throw aborted();
      const { done, value } = await reader.read();
      if (signal?.aborted) throw aborted();
      if (done) {
        pending += decoder.decode();
        finished = true;
      } else {
        onChunk?.();
        total += value.byteLength;
        if (total > limits.maxBytes) throw new StreamLimitError('the response stream is too large');
        pending += decoder.decode(value, { stream: true });
      }
      let start = 0;
      for (;;) {
        if (skipLf && start < pending.length) {
          if (pending[start] === '\n') start += 1;
          skipLf = false;
        }
        let end = -1;
        for (let i = start; i < pending.length; i++) {
          const ch = pending.charCodeAt(i);
          if (ch === 10 || ch === 13) {
            end = i;
            break;
          }
        }
        if (end === -1) break;
        const isCr = pending.charCodeAt(end) === 13;
        const event = line(pending.slice(start, end));
        start = end + 1;
        if (isCr) {
          if (start < pending.length) {
            if (pending[start] === '\n') start += 1;
          } else {
            skipLf = true;
          }
        }
        if (event) yield event;
      }
      pending = pending.slice(start);
      if (pending.length > limits.maxEventChars) throw new StreamLimitError('a line of the stream is too long');
      if (finished) return;
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
    if (!finished) await reader.cancel().catch(() => undefined);
    try {
      reader.releaseLock();
    } catch {
      // The stream already failed; nothing more to release.
    }
  }
}
