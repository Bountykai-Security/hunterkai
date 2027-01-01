import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { ANTHROPIC_VERSION } from '../../src/byok/anthropic.js';
import { ProviderError, type FetchFn } from '../../src/byok/provider.js';
import { emptyConfig, type UserConfig } from '../../src/config.js';
import { AnthropicChatClient } from '../../src/chat/model/anthropic.js';
import { StreamLimitError, readEventStream } from '../../src/chat/model/event-stream.js';
import { NO_STREAM_USAGE_NOTICE, OpenAiChatClient, openAiRequestBody } from '../../src/chat/model/openai.js';
import { isLoopbackHost, localChoiceFromConfig, resolveChatModel } from '../../src/chat/model/setup.js';
import { INVALID_INPUT_MARKER, type ChatModelRequest } from '../../src/chat/model/types.js';
import { redactor } from '../../src/redact.js';
import { daysAfterShippedPrices } from '../support/helpers.js';
import { PACKAGE_ROOT } from './support/chat-fakes.js';

const KEY = 'sk-ant-api03-chat-model-test-key-not-real-0000';
const OPENAI_KEY = 'sk-proj-chat-model-test-key-not-real-0000';
redactor.add(KEY);
redactor.add(OPENAI_KEY);

/** A body that delivers `text` in chunks of `size` bytes. */
function chunked(text: string, size: number): ReadableStream<Uint8Array> {
  const bytes = new TextEncoder().encode(text);
  let offset = 0;
  return new ReadableStream({
    pull(controller) {
      if (offset >= bytes.length) {
        controller.close();
        return;
      }
      controller.enqueue(bytes.subarray(offset, offset + size));
      offset += size;
    },
  });
}

function sse(events: Array<[string | undefined, unknown]>, eol = '\n'): string {
  return events
    .map(([name, data]) => `${name ? `event: ${name}${eol}` : ''}data: ${typeof data === 'string' ? data : JSON.stringify(data)}${eol}${eol}`)
    .join('');
}

function sseResponse(text: string, size = 7, status = 200): Response {
  return new Response(chunked(text, size), { status, headers: { 'content-type': 'text/event-stream' } });
}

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

function request(signal: AbortSignal = new AbortController().signal): ChatModelRequest {
  return {
    system: 'system text',
    messages: [
      { role: 'user', parts: [{ type: 'text', text: 'hello' }] },
      { role: 'assistant', parts: [{ type: 'tool_call', id: 'hk_1', name: 'scan', input: {} }] },
      { role: 'user', parts: [{ type: 'tool_result', id: 'hk_1', content: 'done', isError: false }, { type: 'text', text: 'and?' }] },
    ],
    tools: [{ name: 'scan', description: 'scan it', inputSchema: { type: 'object', properties: {} } }],
    maxOutputTokens: 321,
    signal,
  };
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

const ANTHROPIC_ANSWER: Array<[string, unknown]> = [
  ['message_start', { type: 'message_start', message: { id: 'msg_1', usage: { input_tokens: 120, output_tokens: 1, cache_read_input_tokens: 5 } } }],
  ['content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }],
  ['ping', { type: 'ping' }],
  ['content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Héllo ' } }],
  ['content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'there.' } }],
  ['content_block_stop', { type: 'content_block_stop', index: 0 }],
  ['content_block_start', { type: 'content_block_start', index: 1, content_block: { type: 'tool_use', id: 'toolu_1', name: 'explain', input: {} } }],
  ['content_block_delta', { type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '{"id": "HK-' } }],
  ['content_block_delta', { type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '0001"}' } }],
  ['content_block_stop', { type: 'content_block_stop', index: 1 }],
  ['content_block_start', { type: 'content_block_start', index: 2, content_block: { type: 'tool_use', id: 'toolu_2', name: 'coverage', input: {} } }],
  ['content_block_delta', { type: 'content_block_delta', index: 2, delta: { type: 'input_json_delta', partial_json: '{"broken": ' } }],
  ['message_delta', { type: 'message_delta', delta: { stop_reason: 'tool_use' }, usage: { output_tokens: 40 } }],
  ['message_stop', { type: 'message_stop' }],
];

describe('event-stream reader', () => {
  it('reads events across chunk boundaries and every line ending', async () => {
    for (const eol of ['\n', '\r\n', '\r']) {
      const text = `: a comment${eol}event: one${eol}data: a${eol}data: b${eol}${eol}data: {"x":1}${eol}${eol}data: no blank line at the end`;
      for (const size of [1, 2, 3, 64]) {
        const events = [];
        for await (const event of readEventStream(chunked(text, size))) events.push(event);
        assert.deepEqual(events, [
          { event: 'one', data: 'a\nb' },
          { event: 'message', data: '{"x":1}' },
        ], `eol ${JSON.stringify(eol)}, chunk ${size}`);
      }
    }
  });

  it('stops a body or an event that grows past its cap', async () => {
    await assert.rejects(async () => {
      for await (const _event of readEventStream(chunked(`data: ${'x'.repeat(5000)}\n\n`, 100), { maxBytes: 1000, maxEventChars: 100_000 })) {
        // Reading is the test.
      }
    }, StreamLimitError);
    await assert.rejects(async () => {
      for await (const _event of readEventStream(chunked(`data: ${'x'.repeat(5000)}\n\n`, 100), { maxBytes: 100_000, maxEventChars: 1000 })) {
        // Reading is the test.
      }
    }, StreamLimitError);
  });
});

describe('Anthropic chat client', () => {
  it('streams text and tool calls with usage, and sends the key in its header only', async () => {
    const { fetch, calls } = stubFetch(() => sseResponse(sse(ANTHROPIC_ANSWER)));
    const client = new AnthropicChatClient({ apiKey: KEY, model: 'claude-opus-5-5', fetch });
    const deltas: string[] = [];
    const response = await client.stream(request(), (d) => deltas.push(d));
    assert.equal(deltas.join(''), 'Héllo there.');
    assert.deepEqual(response.parts, [
      { type: 'text', text: 'Héllo there.' },
      { type: 'tool_call', id: 'toolu_1', name: 'explain', input: { id: 'HK-0001' } },
      { type: 'tool_call', id: 'toolu_2', name: 'coverage', input: { [INVALID_INPUT_MARKER]: true } },
    ]);
    assert.equal(response.stop, 'tool_use');
    assert.deepEqual(response.usage, { inputTokens: 120, outputTokens: 40, cacheReadTokens: 5, cacheWriteTokens: 0 });
    const [call] = calls;
    assert.ok(call);
    assert.equal(call.url, 'https://api.anthropic.com/v1/messages');
    assert.equal(call.init.redirect, 'error');
    const headers = call.init.headers as Record<string, string>;
    assert.equal(headers['x-api-key'], KEY);
    assert.equal(headers['anthropic-version'], ANTHROPIC_VERSION);
    assert.equal(headers.authorization, undefined);
    const body = JSON.parse(String(call.init.body)) as Record<string, unknown>;
    assert.ok(!String(call.init.body).includes(KEY));
    assert.equal(body.stream, true);
    assert.equal(body.max_tokens, 321);
    assert.deepEqual(body.tools, [{ name: 'scan', description: 'scan it', input_schema: { type: 'object', properties: {} } }]);
    assert.deepEqual((body.messages as Array<{ content: unknown }>)[2]?.content, [
      { type: 'tool_result', tool_use_id: 'hk_1', content: 'done' },
      { type: 'text', text: 'and?' },
    ]);
  });

  it('maps refusals, errors in the stream, cut streams and HTTP errors without echoing the key', async () => {
    const refusal = stubFetch(() =>
      sseResponse(sse([['message_start', { type: 'message_start', message: { usage: { input_tokens: 3 } } }], ['message_delta', { type: 'message_delta', delta: { stop_reason: 'refusal' } }], ['message_stop', { type: 'message_stop' }]])),
    );
    const refused = await new AnthropicChatClient({ apiKey: KEY, model: 'm', fetch: refusal.fetch }).stream(request(), () => undefined);
    assert.equal(refused.stop, 'refusal');

    const midError = stubFetch(() => sseResponse(sse([['error', { type: 'error', error: { type: 'overloaded_error', message: 'Overloaded' } }]])));
    const overloaded = await failure(new AnthropicChatClient({ apiKey: KEY, model: 'm', fetch: midError.fetch }).stream(request(), () => undefined));
    assert.equal(overloaded.kind, 'server_error');
    assert.ok(overloaded.mayBeBilled && overloaded.retryable);

    const cut = stubFetch(() => sseResponse(sse(ANTHROPIC_ANSWER.slice(0, 5))));
    assert.equal((await failure(new AnthropicChatClient({ apiKey: KEY, model: 'm', fetch: cut.fetch }).stream(request(), () => undefined))).kind, 'cut_stream');

    const denied = stubFetch(
      () => new Response(JSON.stringify({ error: { message: `invalid x-api-key ${KEY}` } }), { status: 401, headers: { 'content-type': 'application/json' } }),
    );
    const auth = await failure(new AnthropicChatClient({ apiKey: KEY, model: 'm', fetch: denied.fetch }).stream(request(), () => undefined));
    assert.equal(auth.kind, 'auth_error');
    assert.equal(auth.mayBeBilled, false);
    assert.ok(!auth.message.includes(KEY));

    const html = stubFetch(() => new Response('<html></html>', { status: 200, headers: { 'content-type': 'text/html' } }));
    assert.equal((await failure(new AnthropicChatClient({ apiKey: KEY, model: 'm', fetch: html.fetch }).stream(request(), () => undefined))).kind, 'invalid_response');
  });

  it('refuses tool arguments nested too deeply', async () => {
    const deepJson = `${'{"a":'.repeat(40)}1${'}'.repeat(40)}`;
    const { fetch } = stubFetch(() =>
      sseResponse(
        sse([
          ['message_start', { type: 'message_start', message: { usage: { input_tokens: 1 } } }],
          ['content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'toolu_1', name: 'scan', input: {} } }],
          ['content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: deepJson } }],
          ['message_delta', { type: 'message_delta', delta: { stop_reason: 'tool_use' } }],
          ['message_stop', { type: 'message_stop' }],
        ]),
      ),
    );
    const response = await new AnthropicChatClient({ apiKey: KEY, model: 'm', fetch }).stream(request(), () => undefined);
    assert.deepEqual(response.parts, [{ type: 'tool_call', id: 'toolu_1', name: 'scan', input: { [INVALID_INPUT_MARKER]: true } }]);
  });

  it('fails a stream that goes quiet, as a timeout', { timeout: 10_000 }, async () => {
    const quiet = stubFetch(
      () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode(sse(ANTHROPIC_ANSWER.slice(0, 2))));
            },
          }),
          { status: 200, headers: { 'content-type': 'text/event-stream' } },
        ),
    );
    const client = new AnthropicChatClient({ apiKey: KEY, model: 'm', fetch: quiet.fetch, idleTimeoutMs: 50 });
    const error = await failure(client.stream(request(), () => undefined));
    assert.equal(error.kind, 'timeout');
  });
});

describe('OpenAI-compatible chat client', () => {
  const chunks: Array<[undefined, unknown]> = [
    [undefined, { choices: [{ index: 0, delta: { role: 'assistant', content: 'Hel' }, finish_reason: null }] }],
    [undefined, { choices: [{ index: 0, delta: { content: 'lo.' }, finish_reason: null }] }],
    [undefined, { choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: 'call_1', type: 'function', function: { name: 'explain', arguments: '' } }] } }] }],
    [undefined, { choices: [{ index: 0, delta: { tool_calls: [{ index: 0, function: { arguments: '{"id":"HK-0002"}' } }] } }] }],
    [undefined, { choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] }],
    [undefined, { choices: [], usage: { prompt_tokens: 100, completion_tokens: 20, prompt_tokens_details: { cached_tokens: 10 } } }],
    [undefined, '[DONE]'],
  ];

  it('streams text and tool calls, asks for usage, and uses the right token field', async () => {
    const { fetch, calls } = stubFetch(() => sseResponse(sse(chunks)));
    const client = new OpenAiChatClient({ apiKey: OPENAI_KEY, model: 'gpt-test', fetch });
    const response = await client.stream(request(), () => undefined);
    assert.deepEqual(response.parts, [
      { type: 'text', text: 'Hello.' },
      { type: 'tool_call', id: 'call_1', name: 'explain', input: { id: 'HK-0002' } },
    ]);
    assert.equal(response.stop, 'tool_use');
    assert.deepEqual(response.usage, { inputTokens: 90, outputTokens: 20, cacheReadTokens: 10, cacheWriteTokens: 0 });
    const [call] = calls;
    assert.ok(call);
    assert.equal(call.url, 'https://api.openai.com/v1/chat/completions');
    assert.equal((call.init.headers as Record<string, string>).authorization, `Bearer ${OPENAI_KEY}`);
    const body = JSON.parse(String(call.init.body)) as Record<string, unknown>;
    assert.equal(body.max_completion_tokens, 321);
    assert.deepEqual(body.stream_options, { include_usage: true });
    const messages = body.messages as Array<Record<string, unknown>>;
    assert.deepEqual(messages.map((m) => m.role), ['system', 'user', 'assistant', 'tool', 'user']);
    assert.equal(messages[3]?.tool_call_id, 'hk_1');
  });

  it('sends a local server no key, accepts a complete JSON answer and maps a content filter to a refusal', async () => {
    const json = stubFetch(
      () =>
        new Response(
          JSON.stringify({ choices: [{ index: 0, message: { content: 'local answer' }, finish_reason: 'stop' }], usage: { prompt_tokens: 7, completion_tokens: 3 } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
    );
    const local = new OpenAiChatClient({ kind: 'local', model: 'small', baseUrl: 'http://127.0.0.1:11434/v1', fetch: json.fetch });
    const response = await local.stream(request(), () => undefined);
    assert.deepEqual(response.parts, [{ type: 'text', text: 'local answer' }]);
    assert.equal(response.usage?.inputTokens, 7);
    const headers = json.calls[0]?.init.headers as Record<string, string>;
    assert.equal(headers.authorization, undefined);
    assert.equal(JSON.parse(String(json.calls[0]?.init.body)).max_tokens, 321);
    assert.equal(local.endpoint, 'http://127.0.0.1:11434');

    const filtered = stubFetch(() => sseResponse(sse([[undefined, { choices: [{ index: 0, delta: {}, finish_reason: 'content_filter' }] }], [undefined, '[DONE]']])));
    const refused = await new OpenAiChatClient({ apiKey: OPENAI_KEY, model: 'm', fetch: filtered.fetch }).stream(request(), () => undefined);
    assert.equal(refused.stop, 'refusal');

    const cut = stubFetch(() => sseResponse(sse(chunks.slice(0, 2))));
    assert.equal((await failure(new OpenAiChatClient({ apiKey: OPENAI_KEY, model: 'm', fetch: cut.fetch }).stream(request(), () => undefined))).kind, 'cut_stream');
  });
});

describe('OpenAI-compatible servers that refuse stream_options', () => {
  const answer = (usage?: unknown): Array<[undefined, unknown]> => [
    [undefined, { choices: [{ index: 0, delta: { role: 'assistant', content: 'Hello.' }, finish_reason: null }] }],
    [undefined, { choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] }],
    ...(usage === undefined ? [] : ([[undefined, { choices: [], usage }]] as Array<[undefined, unknown]>)),
    [undefined, '[DONE]'],
  ];
  const refusal = (status = 400): Response =>
    new Response(JSON.stringify({ error: { message: 'Unrecognized request argument supplied: stream_options' } }), {
      status,
      headers: { 'content-type': 'application/json' },
    });
  const bodyOf = (call: Captured | undefined): Record<string, unknown> => JSON.parse(String(call?.init.body)) as Record<string, unknown>;

  it('retries once without the option, says so once, and leaves it out from then on', async () => {
    const { fetch, calls } = stubFetch((call) => ('stream_options' in bodyOf(call) ? refusal() : sseResponse(sse(answer()))));
    const client = new OpenAiChatClient({ kind: 'local', model: 'small', baseUrl: 'http://localhost:11434/v1', fetch });
    const deltas: string[] = [];
    const first = await client.stream(request(), (delta) => deltas.push(delta));
    assert.equal(calls.length, 2);
    assert.deepEqual(bodyOf(calls[0]).stream_options, { include_usage: true });
    assert.equal('stream_options' in bodyOf(calls[1]), false);
    assert.equal(bodyOf(calls[1]).stream, true, 'the retry still streams');
    assert.deepEqual(first.parts, [{ type: 'text', text: 'Hello.' }]);
    assert.equal(first.usage, null, 'the server reported no usage');
    assert.equal(first.notice, NO_STREAM_USAGE_NOTICE);
    assert.deepEqual(deltas, ['Hello.'], 'the failed attempt delivered no text');

    const second = await client.stream(request(), () => undefined);
    assert.equal(calls.length, 3, 'later calls do not send the option, so they are not refused first');
    assert.equal('stream_options' in bodyOf(calls[2]), false);
    assert.equal(second.notice, undefined, 'the notice comes once');
  });

  it('keeps real usage when the server reports it anyway', async () => {
    const { fetch } = stubFetch((call) =>
      'stream_options' in bodyOf(call) ? refusal() : sseResponse(sse(answer({ prompt_tokens: 40, completion_tokens: 6 }))),
    );
    const response = await new OpenAiChatClient({ apiKey: OPENAI_KEY, model: 'm', baseUrl: 'https://gateway.example.com/v1', fetch }).stream(request(), () => undefined);
    assert.deepEqual(response.usage, { inputTokens: 40, outputTokens: 6, cacheReadTokens: 0, cacheWriteTokens: 0 });
    assert.equal(response.notice, NO_STREAM_USAGE_NOTICE, 'the notice still says what happened');
  });

  it('treats HTTP 422 like HTTP 400', async () => {
    const { fetch, calls } = stubFetch((call) => ('stream_options' in bodyOf(call) ? refusal(422) : sseResponse(sse(answer()))));
    const response = await new OpenAiChatClient({ apiKey: OPENAI_KEY, model: 'm', fetch }).stream(request(), () => undefined);
    assert.equal(calls.length, 2);
    assert.equal(response.notice, NO_STREAM_USAGE_NOTICE);
  });

  it('does not retry any other failure', async () => {
    for (const status of [401, 403, 404, 429, 500, 503]) {
      const { fetch, calls } = stubFetch(() => new Response('{"error":{"message":"no"}}', { status, headers: { 'content-type': 'application/json' } }));
      const error = await failure(new OpenAiChatClient({ apiKey: OPENAI_KEY, model: 'm', fetch }).stream(request(), () => undefined));
      assert.equal(error.status, status);
      assert.equal(calls.length, 1, String(status));
    }
  });

  it('reports the second refusal, and asks with the option again next time', async () => {
    const { fetch, calls } = stubFetch(() => new Response('{"error":{"message":"the model does not exist"}}', { status: 400, headers: { 'content-type': 'application/json' } }));
    const client = new OpenAiChatClient({ apiKey: OPENAI_KEY, model: 'm', fetch });
    const error = await failure(client.stream(request(), () => undefined));
    assert.equal(error.kind, 'client_error');
    assert.match(error.message, /the model does not exist/);
    assert.equal(calls.length, 2);
    assert.ok('stream_options' in bodyOf(calls[0]) && !('stream_options' in bodyOf(calls[1])));
    await failure(client.stream(request(), () => undefined));
    assert.equal(calls.length, 4);
    assert.ok('stream_options' in bodyOf(calls[2]), 'a refusal that is not about the option does not turn it off');
  });

  it('does not retry a call that was cancelled', async () => {
    const controller = new AbortController();
    const { fetch, calls } = stubFetch(() => {
      controller.abort();
      return refusal();
    });
    const error = await failure(new OpenAiChatClient({ apiKey: OPENAI_KEY, model: 'm', fetch }).stream(request(controller.signal), () => undefined));
    assert.equal(calls.length, 1);
    assert.equal(error.status, 400);
  });

  it('builds the request body with or without the option, and nothing else changes', () => {
    const request1 = request();
    const withOption = openAiRequestBody('m', 'https://api.openai.com/v1', request1);
    const without = openAiRequestBody('m', 'https://api.openai.com/v1', request1, false);
    assert.deepEqual(withOption.stream_options, { include_usage: true });
    const { stream_options: _removed, ...rest } = withOption;
    assert.deepEqual(without, rest);
  });
});

describe('chat model resolution', () => {
  const inputs = (config: UserConfig, env: Record<string, string> = {}) => ({
    config,
    env,
    platform: process.platform,
    packageRoot: PACKAGE_ROOT,
    now: daysAfterShippedPrices(8),
  });

  it('uses only HunterKai keys, and never a call it cannot price', async () => {
    await assert.rejects(resolveChatModel(inputs(emptyConfig(), { ANTHROPIC_API_KEY: KEY })), /HUNTERKAI_ANTHROPIC_API_KEY/);
    const model = await resolveChatModel(inputs(emptyConfig(), { HUNTERKAI_ANTHROPIC_API_KEY: KEY }));
    assert.equal(model.client.provider, 'anthropic');
    assert.equal(model.local, false);
    assert.equal(model.price.key, 'anthropic/claude-opus-5-6');
    await assert.rejects(
      resolveChatModel({ ...inputs(emptyConfig(), { HUNTERKAI_ANTHROPIC_API_KEY: KEY }), choice: { provider: 'anthropic', model: 'claude-unknown-9' } }),
      /never sends a call it cannot price/,
    );
    const late = { ...inputs(emptyConfig(), { HUNTERKAI_ANTHROPIC_API_KEY: KEY }), now: daysAfterShippedPrices(90) };
    await assert.rejects(resolveChatModel(late), /prices 90 or more days old are refused/);
    const stale = await resolveChatModel({ ...late, allowStalePrices: true });
    assert.equal(stale.local, false);
  });

  it('runs a local model only on a loopback address, at $0, with no provider key', async () => {
    const config: UserConfig = { version: 1, byok: { provider: 'openai', model: 'small-model', base_url: 'http://localhost:11434/v1' } };
    const model = await resolveChatModel({ ...inputs(config, { HUNTERKAI_OPENAI_API_KEY: OPENAI_KEY }), choice: localChoiceFromConfig(config) });
    assert.equal(model.local, true);
    assert.equal(model.client.provider, 'local');
    assert.deepEqual(model.price.entry, { input: 0, output: 0, cache_read: 0, cache_write: 0 });
    assert.ok(!JSON.stringify(model.client).includes(OPENAI_KEY));
    await assert.rejects(
      resolveChatModel({ ...inputs(config), choice: { provider: 'local', model: 'm', baseUrl: 'https://models.example.com/v1' } }),
      /must run on this machine/,
    );
    assert.throws(() => localChoiceFromConfig(emptyConfig()), /byok\.base_url/);
    for (const host of ['localhost', '127.0.0.1', '127.1.2.3', '[::1]']) assert.ok(isLoopbackHost(host), host);
    for (const host of ['localhost.example.com', '128.0.0.1', '127.0.0.256', '10.0.0.1', 'example.com']) assert.ok(!isLoopbackHost(host), host);
  });

  it('points a paid mode on a loopback address with no price at the local mode', async () => {
    const config: UserConfig = { version: 1, byok: { provider: 'openai', model: 'small-model', base_url: 'http://127.0.0.1:1234/v1' } };
    await assert.rejects(resolveChatModel(inputs(config, { HUNTERKAI_OPENAI_API_KEY: OPENAI_KEY })), /local model mode/);
  });
});
