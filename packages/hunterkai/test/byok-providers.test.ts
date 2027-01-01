import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { ANTHROPIC_VERSION, AnthropicProvider } from '../src/byok/anthropic.js';
import { OpenAiCompatibleProvider } from '../src/byok/openai.js';
import { ProviderError, parseRetryAfter, type FetchFn, type ProviderRequest } from '../src/byok/provider.js';
import { redactor } from '../src/redact.js';
import { hangUntilAborted } from './support/fake-provider.js';

const KEY = 'sk-ant-api03-provider-test-key-not-real-0000';
const OPENAI_KEY = 'sk-proj-provider-test-key-not-real-0000';
redactor.add(KEY);
redactor.add(OPENAI_KEY);

interface Captured {
  url: string;
  init: RequestInit;
}

function stubFetch(respond: (captured: Captured) => Response | Promise<Response>): { fetch: FetchFn; calls: Captured[] } {
  const calls: Captured[] = [];
  const fetch: FetchFn = async (input, init) => {
    const captured = { url: String(input), init: init ?? {} };
    calls.push(captured);
    return respond(captured);
  };
  return { fetch, calls };
}

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
}

function request(signal: AbortSignal = new AbortController().signal): ProviderRequest {
  return { system: 'system text', user: 'user text', maxOutputTokens: 1234, signal };
}

/** What Node's `fetch` throws when it gives up on a response by itself: an error whose cause has a code. */
function fetchError(message: string, code: string): TypeError {
  return new TypeError(message, { cause: Object.assign(new Error('the cause'), { code }) });
}

async function failure(promise: Promise<unknown>): Promise<ProviderError> {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof ProviderError, `expected a ProviderError, got ${String(error)}`);
    return error;
  }
  throw new Error('expected a failure');
}

describe('Anthropic provider', () => {
  const ok = {
    content: [
      { type: 'thinking', thinking: '' },
      { type: 'text', text: '{"atoms":' },
      { type: 'text', text: '[]}' },
    ],
    stop_reason: 'end_turn',
    usage: { input_tokens: 120, output_tokens: 40, cache_read_input_tokens: 5, cache_creation_input_tokens: 0 },
  };

  it('sends one Messages request with the key in x-api-key only', async () => {
    const { fetch, calls } = stubFetch(() => json(200, ok));
    const provider = new AnthropicProvider({ apiKey: KEY, model: 'claude-opus-5-5', fetch });
    const outcome = await provider.complete(request());
    assert.deepEqual(outcome, {
      kind: 'text',
      text: '{"atoms":[]}',
      usage: { inputTokens: 120, outputTokens: 40, cacheReadTokens: 5, cacheWriteTokens: 0 },
      stopReason: 'end_turn',
    });
    const [call] = calls;
    assert.ok(call);
    assert.equal(call.url, 'https://api.anthropic.com/v1/messages');
    assert.equal(call.init.method, 'POST');
    assert.equal(call.init.redirect, 'error', 'a redirect must never carry the key elsewhere');
    const headers = call.init.headers as Record<string, string>;
    assert.equal(headers['x-api-key'], KEY);
    assert.equal(headers['anthropic-version'], ANTHROPIC_VERSION);
    assert.equal(headers.authorization, undefined);
    const body = JSON.parse(String(call.init.body)) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), ['max_tokens', 'messages', 'model', 'system']);
    assert.equal(body.max_tokens, 1234);
    assert.ok(!String(call.init.body).includes(KEY));
  });

  it('reports no usage when the token counts do not say what was billed', async () => {
    const usageOf = async (usage: unknown, details: object = {}) => {
      const { fetch } = stubFetch(() => json(200, { ...ok, usage, ...details }));
      return (await new AnthropicProvider({ apiKey: KEY, model: 'm', fetch }).complete(request())).usage;
    };
    const counts = { input_tokens: 120, output_tokens: 40 };
    for (const unusable of [null, '120', -1, 1.5, 2 ** 53, true, [120]]) {
      for (const field of ['input_tokens', 'output_tokens']) {
        assert.equal(await usageOf({ ...counts, [field]: unusable }), null, `${field}: ${JSON.stringify(unusable)}`);
      }
      // The cached tokens are billed on top of the input tokens; null says that there are none.
      for (const field of ['cache_read_input_tokens', 'cache_creation_input_tokens']) {
        const usage = await usageOf({ ...counts, [field]: unusable });
        const none = { inputTokens: 120, outputTokens: 40, cacheReadTokens: 0, cacheWriteTokens: 0 };
        assert.deepEqual(usage, unusable === null ? none : null, `${field}: ${JSON.stringify(unusable)}`);
      }
    }
    assert.equal(await usageOf({ input_tokens: 0, output_tokens: 0 }), null, 'no call reads nothing');
    assert.equal(await usageOf({ input_tokens: 0, output_tokens: 40, cache_read_input_tokens: 0 }), null);
    assert.equal((await usageOf({ input_tokens: 0, output_tokens: 40, cache_read_input_tokens: 120 }))?.cacheReadTokens, 120);
    assert.equal((await usageOf({ input_tokens: 0, output_tokens: 40, cache_creation_input_tokens: 120 }))?.cacheWriteTokens, 120);
    const nothingWritten = { input_tokens: 120, output_tokens: 0 };
    assert.equal(await usageOf(nothingWritten), null, 'an answer with text has output');
    assert.equal((await usageOf(nothingWritten, { content: [] }))?.inputTokens, 120);
  });

  it('reports a refusal as such', async () => {
    const { fetch } = stubFetch(() => json(200, { content: [], stop_reason: 'refusal', stop_details: { category: 'cyber' }, usage: { input_tokens: 9, output_tokens: 0 } }));
    const outcome = await new AnthropicProvider({ apiKey: KEY, model: 'm', fetch }).complete(request());
    assert.equal(outcome.kind, 'refused');
    assert.equal(outcome.usage?.inputTokens, 9);
  });

  it('classifies HTTP errors and never echoes the key', async () => {
    const cases: Array<[number, string, boolean, boolean]> = [
      [429, 'rate_limited', false, true],
      [529, 'overloaded', false, true],
      [503, 'overloaded', false, true],
      [500, 'server_error', true, true],
      [401, 'auth_error', false, false],
      [400, 'client_error', false, false],
    ];
    for (const [status, kind, billed, retryable] of cases) {
      const { fetch } = stubFetch(() =>
        json(status, { type: 'error', error: { type: 'x', message: `bad key ${KEY} rejected` } }, { 'retry-after': '2' }),
      );
      const error = await failure(new AnthropicProvider({ apiKey: KEY, model: 'm', fetch }).complete(request()));
      assert.equal(error.kind, kind);
      assert.equal(error.status, status);
      assert.equal(error.mayBeBilled, billed);
      assert.equal(error.retryable, retryable);
      assert.equal(error.retryAfterMs, 2000);
      assert.ok(!error.message.includes(KEY), 'the key never appears in an error');
    }
  });

  it('treats a cut or malformed body as a failure', async () => {
    const cut = stubFetch(
      () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('{"content": ['));
              controller.error(new Error('connection reset'));
            },
          }),
          { status: 200 },
        ),
    );
    assert.equal((await failure(new AnthropicProvider({ apiKey: KEY, model: 'm', fetch: cut.fetch }).complete(request()))).kind, 'cut_stream');
    const partial = stubFetch(() => new Response('{"content": [', { status: 200 }));
    assert.equal((await failure(new AnthropicProvider({ apiKey: KEY, model: 'm', fetch: partial.fetch }).complete(request()))).kind, 'cut_stream');
    const shape = stubFetch(() => json(200, { content: 'not a list' }));
    const error = await failure(new AnthropicProvider({ apiKey: KEY, model: 'm', fetch: shape.fetch }).complete(request()));
    assert.equal(error.kind, 'invalid_response');
    assert.ok(error.mayBeBilled);
  });

  it('stops reading a body that grows past the limit', async () => {
    let pulls = 0;
    const huge = stubFetch(
      () =>
        new Response(
          new ReadableStream({
            pull(controller) {
              pulls += 1;
              if (pulls > 64) controller.close();
              else controller.enqueue(new Uint8Array(1024 * 1024));
            },
          }),
          { status: 200 },
        ),
    );
    const error = await failure(new AnthropicProvider({ apiKey: KEY, model: 'm', fetch: huge.fetch }).complete(request()));
    assert.equal(error.kind, 'invalid_response');
    assert.ok(pulls < 64, 'the stream was cancelled early');
  });

  it('tells a timeout from a cancel', async () => {
    const hang: FetchFn = (_input, init) =>
      hangUntilAborted<Response>(init?.signal ?? undefined, () => new DOMException('aborted', 'AbortError'));
    const timeout = await failure(new AnthropicProvider({ apiKey: KEY, model: 'm', fetch: hang }).complete(request(AbortSignal.timeout(20))));
    assert.equal(timeout.kind, 'timeout');
    assert.ok(timeout.mayBeBilled);
    const controller = new AbortController();
    const pending = new AnthropicProvider({ apiKey: KEY, model: 'm', fetch: hang }).complete(request(controller.signal));
    controller.abort();
    assert.equal((await failure(pending)).kind, 'cancelled');
    const unreachable: FetchFn = async () => {
      throw new TypeError('fetch failed');
    };
    assert.equal((await failure(new AnthropicProvider({ apiKey: KEY, model: 'm', fetch: unreachable }).complete(request()))).kind, 'network');
  });

  it('takes the time limit of fetch itself for a timeout, not for a network error', async () => {
    const providers = (fetch: FetchFn) => [
      new AnthropicProvider({ apiKey: KEY, model: 'm', fetch }),
      new OpenAiCompatibleProvider({ apiKey: OPENAI_KEY, model: 'm', fetch }),
    ];
    const noHeader: FetchFn = async () => {
      throw fetchError('fetch failed', 'UND_ERR_HEADERS_TIMEOUT');
    };
    const noMore: FetchFn = async () =>
      new Response(
        new ReadableStream({
          pull(controller) {
            controller.error(fetchError('terminated', 'UND_ERR_BODY_TIMEOUT'));
          },
        }),
        { status: 200 },
      );
    for (const provider of [...providers(noHeader), ...providers(noMore)]) {
      const error = await failure(provider.complete(request()));
      assert.equal(error.kind, 'timeout', provider.id);
      assert.equal(error.message, 'the provider did not answer in time');
      assert.ok(error.mayBeBilled && !error.retryable, 'the provider has the request: it is booked, and not sent again');
    }
    // No connection at all is another matter: the provider never got the request.
    const noConnection: FetchFn = async () => {
      throw fetchError('fetch failed', 'UND_ERR_CONNECT_TIMEOUT');
    };
    for (const provider of providers(noConnection)) assert.equal((await failure(provider.complete(request()))).kind, 'network');
    // A call that the user cancelled stays cancelled, whatever is thrown.
    for (const provider of providers(noHeader)) assert.equal((await failure(provider.complete(request(AbortSignal.abort())))).kind, 'cancelled');
  });

  it('uses a configured base URL', async () => {
    const { fetch, calls } = stubFetch(() => json(200, ok));
    await new AnthropicProvider({ apiKey: KEY, model: 'm', fetch, baseUrl: 'https://gateway.example.com/anthropic/' }).complete(request());
    assert.equal(calls[0]?.url, 'https://gateway.example.com/anthropic/v1/messages');
  });
});

describe('OpenAI-compatible provider', () => {
  const ok = {
    choices: [{ message: { content: '{"atoms":[]}', refusal: null }, finish_reason: 'stop' }],
    usage: { prompt_tokens: 100, completion_tokens: 20, prompt_tokens_details: { cached_tokens: 30 } },
  };

  it('sends a chat completion with a bearer key and maps usage', async () => {
    const { fetch, calls } = stubFetch(() => json(200, ok));
    const outcome = await new OpenAiCompatibleProvider({ apiKey: OPENAI_KEY, model: 'gpt-x', fetch }).complete(request());
    assert.deepEqual(outcome, {
      kind: 'text',
      text: '{"atoms":[]}',
      usage: { inputTokens: 70, outputTokens: 20, cacheReadTokens: 30, cacheWriteTokens: 0 },
      stopReason: 'stop',
    });
    const call = calls[0];
    assert.ok(call);
    assert.equal(call.url, 'https://api.openai.com/v1/chat/completions');
    assert.equal((call.init.headers as Record<string, string>).authorization, `Bearer ${OPENAI_KEY}`);
    assert.equal(call.init.redirect, 'error');
    const body = JSON.parse(String(call.init.body)) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), ['max_completion_tokens', 'messages', 'model']);
    assert.equal(body.max_completion_tokens, 1234);
  });

  it('reports no usage when the token counts do not say what was billed', async () => {
    const usageOf = async (usage: unknown, details: object = {}) => {
      const { fetch } = stubFetch(() => json(200, { ...ok, usage, ...details }));
      return (await new OpenAiCompatibleProvider({ apiKey: OPENAI_KEY, model: 'm', fetch }).complete(request())).usage;
    };
    const counts = { prompt_tokens: 100, completion_tokens: 20 };
    for (const unusable of [null, '100', -1, 1.5, 2 ** 53, true, [100]]) {
      for (const field of ['prompt_tokens', 'completion_tokens']) {
        assert.equal(await usageOf({ ...counts, [field]: unusable, prompt_tokens_details: { cached_tokens: 30 } }), null, `${field}: ${JSON.stringify(unusable)}`);
      }
      // The cached tokens are part of the prompt's: without their count, all are booked at the full price.
      const uncached = { inputTokens: 100, outputTokens: 20, cacheReadTokens: 0, cacheWriteTokens: 0 };
      assert.deepEqual(await usageOf({ ...counts, prompt_tokens_details: { cached_tokens: unusable } }), uncached);
    }
    assert.equal(await usageOf(null), null);
    assert.equal(await usageOf({ prompt_tokens: 0, completion_tokens: 0 }), null, 'no call reads nothing');
    assert.equal((await usageOf({ ...counts, prompt_tokens_details: { cached_tokens: 100 } }))?.cacheReadTokens, 100);
    const nothingWritten = { prompt_tokens: 100, completion_tokens: 0 };
    assert.equal(await usageOf(nothingWritten), null, 'an answer with text has output');
    assert.equal(await usageOf(nothingWritten, { choices: [{ message: { refusal: 'I cannot help with that.' } }] }), null);
    assert.equal((await usageOf(nothingWritten, { choices: [{ message: { content: '' }, finish_reason: 'content_filter' }] }))?.inputTokens, 100);
  });

  it('uses max_tokens with other compatible servers', async () => {
    const { fetch, calls } = stubFetch(() => json(200, ok));
    await new OpenAiCompatibleProvider({ apiKey: OPENAI_KEY, model: 'local', fetch, baseUrl: 'http://localhost:8080/v1' }).complete(request());
    assert.equal(calls[0]?.url, 'http://localhost:8080/v1/chat/completions');
    assert.equal((JSON.parse(String(calls[0]?.init.body)) as Record<string, unknown>).max_tokens, 1234);
  });

  it('reports refusals and content filtering', async () => {
    for (const choice of [
      { message: { content: null, refusal: 'I cannot help with that.' }, finish_reason: 'stop' },
      { message: { content: '' }, finish_reason: 'content_filter' },
    ]) {
      const { fetch } = stubFetch(() => json(200, { choices: [choice] }));
      assert.equal((await new OpenAiCompatibleProvider({ apiKey: OPENAI_KEY, model: 'm', fetch }).complete(request())).kind, 'refused');
    }
  });

  it('classifies errors without echoing the key', async () => {
    const { fetch } = stubFetch(() => json(429, { error: { message: `Incorrect API key provided: ${OPENAI_KEY}` } }));
    const error = await failure(new OpenAiCompatibleProvider({ apiKey: OPENAI_KEY, model: 'm', fetch }).complete(request()));
    assert.equal(error.kind, 'rate_limited');
    assert.ok(!error.message.includes(OPENAI_KEY));
  });
});

describe('the excerpt of an error response', () => {
  // Keys of no known shape: the redactor finds each by its whole value only.
  const GATEWAY_KEY = 'gateway-credential-not-real-0000';
  const LONG_KEY = 'gateway-credential-not-real-'.repeat(8);
  redactor.add(GATEWAY_KEY);
  redactor.add(LONG_KEY);

  /** What the error about a response with this body says after the status, for both providers. */
  async function excerpts(body: string): Promise<string[]> {
    const { fetch } = stubFetch(() => new Response(body, { status: 400 }));
    const options = { apiKey: GATEWAY_KEY, model: 'm', fetch };
    const errors = [new AnthropicProvider(options), new OpenAiCompatibleProvider(options)].map((provider) => failure(provider.complete(request())));
    return (await Promise.all(errors)).map((error) => error.message.replace(/^.*? returned HTTP 400(: )?/, ''));
  }

  it('holds no part of a key that crosses its end', async () => {
    const shapes: Array<(message: string) => string> = [
      (message) => JSON.stringify({ type: 'error', error: { type: 'invalid_request_error', message } }),
      (message) => JSON.stringify({ error: message }),
      (message) => message,
    ];
    for (const shape of shapes) {
      for (let before = 301 - GATEWAY_KEY.length; before < 300; before += 1) {
        for (const said of await excerpts(shape(`${'x'.repeat(before)}${GATEWAY_KEY} was not accepted`))) {
          assert.ok(!said.includes('g'), said);
          assert.equal(said, `${'x'.repeat(before)}[redacted] was not accepted`.slice(0, 300));
        }
      }
    }
  });

  it('holds no part of a long key that the response repeats', async () => {
    for (const said of await excerpts(`${LONG_KEY} `.repeat(20))) assert.equal(said, '[redacted] '.repeat(20));
  });

  it('is the message of a long JSON error too', async () => {
    const body = JSON.stringify({ error: { type: 'invalid_request_error', param: 'p'.repeat(3000), message: 'the prompt is too long' } });
    assert.deepEqual(await excerpts(body), ['the prompt is too long', 'the prompt is too long']);
  });
});

describe('retry-after', () => {
  it('parses seconds and dates, however long the wait', () => {
    assert.equal(parseRetryAfter(null), undefined);
    assert.equal(parseRetryAfter('3'), 3000);
    assert.equal(parseRetryAfter('3600'), 3_600_000, 'the whole wait: whoever waits decides what is too long');
    assert.equal(parseRetryAfter('soon'), undefined);
    const now = Date.parse('2026-11-11T00:00:00Z');
    assert.equal(parseRetryAfter('Wed, 11 Nov 2026 00:00:05 GMT', now), 5000);
    assert.equal(parseRetryAfter('Wed, 11 Nov 2026 00:00:00 GMT', now + 9000), 0);
  });
});

describe('follow-up turns', () => {
  const previous = [
    { role: 'user' as const, content: 'the first question' },
    { role: 'assistant' as const, content: '{"atoms":[{"atom":"decline","reason":"other"}]}' },
  ];

  it('the Anthropic provider sends earlier turns before the new one', async () => {
    const { fetch, calls } = stubFetch(() => json(200, { content: [{ type: 'text', text: '{}' }], stop_reason: 'end_turn' }));
    await new AnthropicProvider({ apiKey: KEY, model: 'm', fetch }).complete({ ...request(), previous, user: 'the follow-up' });
    const body = JSON.parse(String(calls[0]?.init.body)) as { system: string; messages: Array<{ role: string; content: string }> };
    assert.equal(body.system, 'system text');
    assert.deepEqual(body.messages, [...previous, { role: 'user', content: 'the follow-up' }]);
    const first = JSON.parse(String((await stubAndSend((f) => new AnthropicProvider({ apiKey: KEY, model: 'm', fetch: f }))).init.body)) as {
      messages: unknown[];
    };
    assert.deepEqual(first.messages, [{ role: 'user', content: 'user text' }], 'a first turn is one message');
  });

  it('the OpenAI-compatible provider sends earlier turns after the system prompt', async () => {
    const answer = { choices: [{ message: { content: '{}' }, finish_reason: 'stop' }] };
    const { fetch, calls } = stubFetch(() => json(200, answer));
    await new OpenAiCompatibleProvider({ apiKey: OPENAI_KEY, model: 'm', fetch }).complete({ ...request(), previous, user: 'the follow-up' });
    const body = JSON.parse(String(calls[0]?.init.body)) as { messages: Array<{ role: string; content: string }> };
    assert.deepEqual(body.messages, [{ role: 'system', content: 'system text' }, ...previous, { role: 'user', content: 'the follow-up' }]);
  });
});

/** Send one first-turn request through a provider built on a stub, and return what was sent. */
async function stubAndSend(build: (fetch: FetchFn) => { complete(r: ProviderRequest): Promise<unknown> }): Promise<Captured> {
  const { fetch, calls } = stubFetch(() => json(200, { content: [{ type: 'text', text: '{}' }], stop_reason: 'end_turn' }));
  await build(fetch).complete(request());
  const [call] = calls;
  assert.ok(call);
  return call;
}
