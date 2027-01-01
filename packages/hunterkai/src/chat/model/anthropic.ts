/**
 * Streaming chat with tools over the Anthropic Messages API.
 *
 * It speaks the same API version, base URL rules and key header as the BYOK funnel's Anthropic
 * provider, with `stream: true` and tool definitions added. No server-side fallback to another
 * model is requested: every call is priced against the one model the user chose.
 *
 * @module
 */

import { ANTHROPIC_BASE_URL, ANTHROPIC_VERSION } from '../../byok/anthropic.js';
import { ProviderError, tokenCount, type FetchFn, type ProviderUsage } from '../../byok/provider.js';
import type { AssistantPart, ChatMessage } from '../messages.js';
import type { StreamEvent } from './event-stream.js';
import { endpointOrigin, eventJson, openStream, streamFailure } from './http.js';
import {
  INVALID_INPUT_MARKER,
  MAX_ANSWER_CHARS,
  MAX_TOOL_CALLS_PER_ANSWER,
  MAX_TOOL_INPUT_CHARS,
  parseToolInput,
  toolInputFromValue,
  type ChatModelClient,
  type ChatModelRequest,
  type ChatModelResponse,
  type ChatStopReason,
} from './types.js';

const LABEL = 'the Anthropic API';
/** Content blocks accepted in one answer. */
const MAX_BLOCKS = 512;

/** Options of the Anthropic chat client. */
export interface AnthropicChatOptions {
  readonly apiKey: string;
  readonly model: string;
  readonly baseUrl?: string;
  readonly fetch?: FetchFn;
  /** Fail a stream that sends nothing for this long (default 120 s). */
  readonly idleTimeoutMs?: number;
}

/** The request body for one streamed call. */
export function anthropicRequestBody(model: string, request: ChatModelRequest): Record<string, unknown> {
  return {
    model,
    max_tokens: request.maxOutputTokens,
    system: request.system,
    messages: request.messages.map(toAnthropicMessage),
    ...(request.tools.length > 0
      ? { tools: request.tools.map((t) => ({ name: t.name, description: t.description, input_schema: t.inputSchema })) }
      : {}),
    stream: true,
  };
}

function toAnthropicMessage(message: ChatMessage): Record<string, unknown> {
  if (message.role === 'user') {
    return {
      role: 'user',
      content: message.parts.map((part) =>
        part.type === 'text'
          ? { type: 'text', text: part.text }
          : { type: 'tool_result', tool_use_id: part.id, content: part.content, ...(part.isError ? { is_error: true } : {}) },
      ),
    };
  }
  return {
    role: 'assistant',
    content: message.parts.map((part) =>
      part.type === 'text'
        ? { type: 'text', text: part.text }
        : { type: 'tool_use', id: part.id, name: part.name, input: part.input },
    ),
  };
}

type Block =
  | { kind: 'text'; text: string }
  | { kind: 'tool'; id: string; name: string; json: string; overflow: boolean; startInput: Record<string, unknown> | undefined }
  | { kind: 'other' };

function asObject(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}

function stopReason(value: string | null): ChatStopReason {
  switch (value) {
    case 'end_turn':
    case 'stop_sequence':
      return 'end_turn';
    case 'tool_use':
      return 'tool_use';
    case 'max_tokens':
    case 'model_context_window_exceeded':
      return 'max_tokens';
    case 'refusal':
      return 'refusal';
    default:
      return 'other';
  }
}

/** Running usage: `message_start` gives the input side, `message_delta` the cumulative output. */
class UsageTally {
  private seen = false;
  private readonly usage: ProviderUsage = { inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 };

  add(raw: Record<string, unknown> | undefined): void {
    if (!raw) return;
    this.seen = true;
    if ('input_tokens' in raw) this.usage.inputTokens = tokenCount(raw.input_tokens);
    if ('output_tokens' in raw) this.usage.outputTokens = tokenCount(raw.output_tokens);
    if ('cache_read_input_tokens' in raw) this.usage.cacheReadTokens = tokenCount(raw.cache_read_input_tokens);
    if ('cache_creation_input_tokens' in raw) this.usage.cacheWriteTokens = tokenCount(raw.cache_creation_input_tokens);
  }

  result(): ProviderUsage | null {
    return this.seen ? { ...this.usage } : null;
  }
}

/** Read one streamed answer. Exported for tests. */
export async function readAnthropicStream(
  events: AsyncGenerator<StreamEvent, void, undefined>,
  onText: (delta: string) => void,
): Promise<ChatModelResponse> {
  const blocks = new Map<number, Block>();
  const usage = new UsageTally();
  let stop: string | null = null;
  let complete = false;
  let textChars = 0;
  for await (const event of events) {
    if (event.event === 'ping') continue;
    const data = eventJson(event.data, LABEL);
    const type = typeof data.type === 'string' ? data.type : event.event;
    if (type === 'message_start') {
      usage.add(asObject(asObject(data.message)?.usage));
    } else if (type === 'content_block_start') {
      const index = data.index;
      const block = asObject(data.content_block);
      if (typeof index !== 'number' || !Number.isSafeInteger(index) || index < 0 || !block) continue;
      if (blocks.size >= MAX_BLOCKS && !blocks.has(index)) continue;
      if (block.type === 'text') {
        const text = typeof block.text === 'string' ? block.text : '';
        blocks.set(index, { kind: 'text', text: '' });
        if (text) textChars = appendText(blocks.get(index), text, textChars, onText);
      } else if (block.type === 'tool_use') {
        blocks.set(index, {
          kind: 'tool',
          id: typeof block.id === 'string' ? block.id.slice(0, 256) : '',
          name: typeof block.name === 'string' ? block.name.slice(0, 256) : '',
          json: '',
          overflow: false,
          startInput: asObject(block.input),
        });
      } else {
        blocks.set(index, { kind: 'other' });
      }
    } else if (type === 'content_block_delta') {
      const index = data.index;
      const delta = asObject(data.delta);
      if (typeof index !== 'number' || !delta) continue;
      const block = blocks.get(index);
      if (delta.type === 'text_delta' && typeof delta.text === 'string') {
        textChars = appendText(block, delta.text, textChars, onText);
      } else if (delta.type === 'input_json_delta' && typeof delta.partial_json === 'string' && block?.kind === 'tool') {
        if (block.json.length + delta.partial_json.length <= MAX_TOOL_INPUT_CHARS) block.json += delta.partial_json;
        else block.overflow = true;
      }
    } else if (type === 'message_delta') {
      const delta = asObject(data.delta);
      if (delta && typeof delta.stop_reason === 'string') stop = delta.stop_reason;
      usage.add(asObject(data.usage));
    } else if (type === 'message_stop') {
      complete = true;
      break;
    } else if (type === 'error') {
      const error = asObject(data.error);
      const kind = typeof error?.type === 'string' ? error.type.slice(0, 64) : 'error';
      const message = typeof error?.message === 'string' ? error.message.slice(0, 300) : '';
      throw new ProviderError('server_error', `${LABEL} reported an error during the answer (${kind}${message ? `: ${message}` : ''})`);
    }
  }
  if (!complete) throw new ProviderError('cut_stream', `${LABEL} stream ended before the answer was complete`);

  const parts: AssistantPart[] = [];
  let calls = 0;
  for (const index of [...blocks.keys()].sort((a, b) => a - b)) {
    const block = blocks.get(index);
    if (!block || block.kind === 'other') continue;
    if (block.kind === 'text') {
      if (block.text !== '') parts.push({ type: 'text', text: block.text });
      continue;
    }
    if (calls >= MAX_TOOL_CALLS_PER_ANSWER) continue;
    calls += 1;
    const startsFilled = block.startInput !== undefined && Object.keys(block.startInput).length > 0;
    const parsed = block.overflow
      ? undefined
      : block.json === '' && startsFilled
        ? toolInputFromValue(block.startInput)
        : parseToolInput(block.json);
    const input = parsed ?? { [INVALID_INPUT_MARKER]: true };
    parts.push({ type: 'tool_call', id: block.id, name: block.name, input });
  }
  return { parts, stop: stopReason(stop), usage: usage.result() };
}

/** Append a text delta to a text block, within the answer cap. Returns the new total. */
function appendText(block: Block | undefined, text: string, total: number, onText: (delta: string) => void): number {
  if (!block || block.kind !== 'text') return total;
  const room = MAX_ANSWER_CHARS - total;
  if (room <= 0) return total;
  const piece = text.length > room ? text.slice(0, room) : text;
  block.text += piece;
  onText(piece);
  return total + piece.length;
}

/** Streams chat answers from the Anthropic Messages API. */
export class AnthropicChatClient implements ChatModelClient {
  readonly provider = 'anthropic' as const;
  readonly model: string;
  readonly endpoint: string;
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly fetchFn: FetchFn;
  private readonly idleTimeoutMs: number;

  constructor(options: AnthropicChatOptions) {
    this.apiKey = options.apiKey;
    this.model = options.model;
    this.baseUrl = (options.baseUrl ?? ANTHROPIC_BASE_URL).replace(/\/+$/, '');
    this.endpoint = endpointOrigin(this.baseUrl);
    this.fetchFn = options.fetch ?? globalThis.fetch;
    this.idleTimeoutMs = options.idleTimeoutMs ?? 120_000;
  }

  async stream(request: ChatModelRequest, onText: (delta: string) => void): Promise<ChatModelResponse> {
    const handle = await openStream({
      fetch: this.fetchFn,
      url: `${this.baseUrl}/v1/messages`,
      headers: {
        'content-type': 'application/json',
        accept: 'text/event-stream',
        'x-api-key': this.apiKey,
        'anthropic-version': ANTHROPIC_VERSION,
      },
      body: JSON.stringify(anthropicRequestBody(this.model, request)),
      signal: request.signal,
      idleTimeoutMs: this.idleTimeoutMs,
      label: LABEL,
    });
    try {
      if (handle.opened.kind !== 'events') throw new ProviderError('invalid_response', `${LABEL} did not answer with an event stream`);
      return await readAnthropicStream(handle.opened.events, onText);
    } catch (error) {
      throw streamFailure(error, handle.signal, LABEL);
    } finally {
      handle.close();
    }
  }
}
